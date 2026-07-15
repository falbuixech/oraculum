from __future__ import annotations

import ipaddress
import re
import socket
import subprocess
from functools import lru_cache

from oraculum.utils import arp_scan, is_windows, ping_host


@lru_cache(maxsize=1)
def auto_detect_subnet() -> str:
    """Detecta automaticamente la subred local (CIDR /24) de la maquina.

    Usa ipconfig en Windows o ip/ifconfig en Linux para encontrar la IP
    local no-loopback y derivar la subred. El resultado se cachea con
    lru_cache para evitar re-ejecutar comandos costosos.

    Returns:
        Subred en formato CIDR (ej. '192.168.1.0/24').
    """
    if is_windows():
        return _detect_subnet_windows()
    return _detect_subnet_linux()


def _detect_subnet_windows() -> str:
    """Detecta la subred local en Windows usando ipconfig.

    Busca direcciones IPv4 no APIPA (169.254.x.x) ni loopback y deriva
    la subred /24. Si falla, delega en _detect_subnet_fallback.

    Returns:
        Subred en formato CIDR (ej. '192.168.1.0/24').
    """
    try:
        proc = subprocess.run(
            ["ipconfig"],
            capture_output=True,
            text=True,
            timeout=10,
        )
        if proc.returncode == 0:
            for match in re.finditer(
                r"(?:IPv4|Direcci[oó]n|IP)[.\s]*:?\s*([\d.]+)",
                proc.stdout,
                re.IGNORECASE,
            ):
                ip = match.group(1)
                try:
                    ipaddress.IPv4Address(ip)
                except ValueError:
                    continue
                if ip.startswith("169.254.") or ip.startswith("127."):
                    continue
                subnet = _infer_subnet_from_ip(ip)
                if subnet:
                    return subnet
    except (subprocess.TimeoutExpired, OSError):
        pass

    return _detect_subnet_fallback()


def _detect_subnet_linux() -> str:
    """Detecta la subred local en Linux usando ip, ifconfig y hostname -I.

    Prueba multiples comandos en orden de preferencia (ip > ifconfig >
    hostname -I). Filtra direcciones loopback y APIPA. Si todos fallan,
    usa _detect_subnet_fallback.

    Returns:
        Subred en formato CIDR (ej. '192.168.1.0/24').
    """
    for cmd in (["ip", "-o", "-4", "addr", "show", "scope", "global"], ["ip", "-4", "addr", "show"]):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                for match in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)", proc.stdout):
                    ip = match.group(1)
                    if ip.startswith("127.") or ip.startswith("169.254."):
                        continue
                    subnet = _infer_subnet_from_ip(ip)
                    if subnet:
                        return subnet
        except (subprocess.TimeoutExpired, OSError):
            pass

    for cmd in (["ifconfig"],):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                for match in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)", proc.stdout):
                    ip = match.group(1)
                    if ip.startswith("127.") or ip.startswith("169.254."):
                        continue
                    subnet = _infer_subnet_from_ip(ip)
                    if subnet:
                        return subnet
        except (subprocess.TimeoutExpired, OSError):
            pass

    for cmd in (["hostname", "-I"],):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            if proc.returncode == 0:
                tokens = proc.stdout.strip().split()
                for token in tokens:
                    token = token.strip()
                    if not token or token.startswith("127.") or token.startswith("169.254."):
                        continue
                    subnet = _infer_subnet_from_ip(token)
                    if subnet:
                        return subnet
        except (subprocess.TimeoutExpired, OSError):
            pass

    return _detect_subnet_fallback()


def _detect_subnet_fallback() -> str:
    """Metodo de ultimo recurso: detecta la IP conectandose a 8.8.8.8.

    Crea un socket UDP que no envia datos reales pero obtiene la IP local
    de la ruta por defecto. Si falla, devuelve '192.168.1.0/24' como
    valor seguro predecible.

    Returns:
        Subred en formato CIDR.
    """
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return _infer_subnet_from_ip(ip) or "192.168.1.0/24"
    except OSError:
        return "192.168.1.0/24"


def _infer_subnet_from_ip(ip: str) -> str | None:
    """Deriva una subred /24 a partir de una direccion IP.

    Valida que la IP sea una IPv4 valida y extrae los tres primeros octetos
    para formar la subred.

    Args:
        ip: Direccion IPv4 en formato decimal (ej. '192.168.1.42').

    Returns:
        Subred /24 (ej. '192.168.1.0/24') o None si la IP no es valida.
    """
    try:
        ipaddress.IPv4Address(ip)
    except ValueError:
        return None
    parts = ip.split(".")
    if len(parts) != 4:
        return None
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"


def scan_subnet(subnet: str | None = None, ping_fallback: bool = True) -> list[dict[str, str]]:
    """Escanea una subred IP para descubrir hosts activos.

    Combina ARP scan (rapido, pasivo) con ping fallback para hosts que
    no aparecen en la tabla ARP. Ademas descubre subredes adicionales
    desde la tabla ARP del sistema. Rechaza subredes mayores de /16 por
    seguridad.

    Args:
        subnet: Subred CIDR a escanear. None = autodetectar.
        ping_fallback: Si True, usa ping para hosts no detectados por ARP.

    Returns:
        Lista de diccionarios con 'ip' y 'mac' para cada host descubierto.
    """
    if subnet is None:
        subnet = auto_detect_subnet()

    cidr = subnet if "/" in subnet else f"{subnet}/24"
    try:
        network = ipaddress.IPv4Network(cidr, strict=False)
    except ValueError:
        return [{"error": f"Invalid subnet: {subnet}"}]

    if network.num_addresses > 2**16:
        return [{"error": f"Subnet too large: {cidr}"}]

    base_addr = str(network.network_address)
    clean_subnet = f"{base_addr}/24"

    arp_results = arp_scan(clean_subnet)

    if arp_results and not ping_fallback:
        return arp_results

    arp_ips = {h["ip"] for h in arp_results}
    for addr in network.hosts():
        ip = str(addr)
        if ip == base_addr or ip in arp_ips:
            continue
        if ping_host(ip):
            arp_results.append({"ip": ip, "mac": ""})

    extra_subnets = _discover_extra_subnets_from_arp()
    for extra_subnet in extra_subnets:
        extra_cidr = extra_subnet if "/" in extra_subnet else f"{extra_subnet}/24"
        try:
            extra_network = ipaddress.IPv4Network(extra_cidr, strict=False)
        except ValueError:
            continue
        for addr in extra_network.hosts():
            ip = str(addr)
            if ip in arp_ips:
                continue
            if ping_host(ip):
                arp_results.append({"ip": ip, "mac": ""})
                arp_ips.add(ip)

    return arp_results


def _discover_extra_subnets_from_arp() -> list[str]:
    """Descubre subredes adicionales analizando la tabla ARP del sistema.

    Ejecuta 'arp -a' y extrae los prefijos /24 de las IPs listadas,
    excluyendo multicast (224.x, 239.x), loopback y APIPA, y la subred
    local autodetectada. Util para encontrar segmentos de red vecinos
    no obvios.

    Returns:
        Lista de subredes /24 adicionales descubiertas (ej. ['10.0.0.0/24']).
    """
    import subprocess

    extra: list[str] = []
    try:
        proc = subprocess.run(
            ["arp", "-a"], capture_output=True, text=True, timeout=15
        )
        if proc.returncode != 0:
            return extra
    except (subprocess.TimeoutExpired, OSError):
        return extra

    subnets_seen: set[str] = set()
    known_ips = re.findall(r"\b(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}\b", proc.stdout)
    for ip_prefix in known_ips:
        if ip_prefix.startswith("127.") or ip_prefix.startswith("169.254.") or ip_prefix.startswith("224.") or ip_prefix.startswith("239."):
            continue
        subnets_seen.add(ip_prefix)

    auto_subnet = auto_detect_subnet()
    auto_prefix = ".".join(auto_subnet.split(".")[:3]) if auto_subnet else ""

    for prefix in sorted(subnets_seen):
        if prefix == auto_prefix:
            continue
        extra.append(f"{prefix}.0/24")

    return extra
