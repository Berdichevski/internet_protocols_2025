import socket


def scan_tcp(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)
        result = sock.connect_ex((ip, port))
        if result == 0:
            return True
        else:
            return False
    except socket.error:
        return False
    finally:
        sock.close()


def scan_udp(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(1)
        sock.sendto(b'', (ip, port))
        sock.recvfrom(1024)
        return True
    except socket.timeout:
        return False
    except socket.error:
        return False
    finally:
        sock.close()


def scan_ports(ip, ports):
    print(f"Сканирование портов для {ip}")
    for port in ports:
        tcp_status = "\033[32mоткрыт\033[0m" if scan_tcp(ip, port) else "закрыт"
        udp_status = "\033[32mоткрыт\033[0m" if scan_udp(ip, port) else "возможно открыт"

        print(f"Порт {port} TCP: {tcp_status}, UDP: {udp_status}")


if __name__ == "__main__":
    host = input("Введите IP-адрес или доменное имя для сканирования: ")
    ip = socket.gethostbyname(host)
    port_range = input("Введите диапазон портов для сканирования через дефис: ")

    start_port, end_port = map(int, port_range.split('-'))
    ports = list(range(start_port, end_port + 1))

    scan_ports(ip, ports)
