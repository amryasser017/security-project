"""
Simple LAN host discovery for the Attacker screen.

Scope: this only pings hosts on the operator's OWN local /24 subnet to populate
a list of reachable IPs for the lab demo (so you can see the three laptops).
It uses ordinary ICMP ping via the system `ping` command -- no raw sockets, no
ARP spoofing, nothing that touches a device you do not control. Use it only on
your own network.
"""

import ipaddress
import platform
import socket
import subprocess
import concurrent.futures


def local_ip() -> str:
    """Best-effort local IP of this machine."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def _ping(ip: str) -> bool:
    count_flag = "-n" if platform.system().lower() == "windows" else "-c"
    timeout_flag = "-w" if platform.system().lower() == "windows" else "-W"
    timeout_val = "500" if platform.system().lower() == "windows" else "1"
    try:
        r = subprocess.run(
            ["ping", count_flag, "1", timeout_flag, timeout_val, ip],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=3)
        return r.returncode == 0
    except (subprocess.TimeoutExpired, OSError):
        return False


def scan_subnet(progress=None):
    """Ping every host in this machine's /24. Returns a sorted list of live IPs.
    `progress(done, total)` is called as it goes, for a GUI progress bar."""
    my_ip = local_ip()
    net = ipaddress.ip_network(my_ip + "/24", strict=False)
    hosts = [str(h) for h in net.hosts()]
    live = []
    done = 0
    with concurrent.futures.ThreadPoolExecutor(max_workers=64) as ex:
        futures = {ex.submit(_ping, ip): ip for ip in hosts}
        for fut in concurrent.futures.as_completed(futures):
            done += 1
            if progress:
                progress(done, len(hosts))
            if fut.result():
                live.append(futures[fut])
    live.sort(key=lambda ip: tuple(int(x) for x in ip.split(".")))
    return my_ip, live


if __name__ == "__main__":
    me, hosts = scan_subnet(lambda d, t: None)
    print(f"This machine: {me}")
    print("Live hosts on the local /24:")
    for h in hosts:
        print(" ", h)
