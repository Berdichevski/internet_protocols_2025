import argparse
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
import sys

def detect_tcp_protocol(s):
    try:
        s.settimeout(0.5)
        try:
            banner = s.recv(1024).decode(errors='ignore')
        except Exception:
            banner = ""
        if not banner.strip():
            try:
                s.sendall(b"HEAD / HTTP/1.0\r\n\r\n")
                banner = s.recv(1024).decode(errors='ignore')
            except Exception:
                banner = ""
        banner_lower = banner.lower()
        if "http" in banner_lower:
            protocol = "HTTP"
        elif "smtp" in banner_lower:
            protocol = "SMTP"
        elif "pop3" in banner_lower or "+ok" in banner_lower:
            protocol = "POP3"
        elif "imap" in banner_lower:
            protocol = "IMAP"
        elif "ssh" in banner_lower:
            protocol = "SSH"
        elif "ftp" in banner_lower:
            protocol = "FTP"
        else:
            protocol = ""
    except Exception:
        protocol = ""
    return protocol

def scan_tcp(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(1)
        result = s.connect_ex((ip, port))
        if result == 0:
            protocol = detect_tcp_protocol(s)
            return port, protocol
        else:
            return None
    except Exception as e:
        if "permission" in str(e).lower():
            print("Ошибка доступа!")
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass

def scan_udp(ip, port):
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1)
        queries = [
            (b'\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01', "DNS"),
            (b'\x1b' + 47 * b'\0', "SNTP")
        ]
        for query, proto_name in queries:
            s.sendto(query, (ip, port))
            try:
                data, _ = s.recvfrom(1024)
                if data:
                    if proto_name == "DNS":
                        if data[:2] == b'\x12\x34':
                            return port, "DNS"
                    elif proto_name == "SNTP":
                        if len(data) == 48:
                            return port, "SNTP"
            except Exception:
                continue
        return None
    except Exception as e:
        if "permission" in str(e).lower():
            print("Недостаточно прав!")
        return None
    finally:
        try:
            s.close()
        except Exception:
            pass

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("host", help="IP адрес или доменное имя")
    parser.add_argument("-t", "--tcp", action="store_true", help="TCP-порты")
    parser.add_argument("-u", "--udp", action="store_true", help="UDP-порты")
    parser.add_argument("-p", "--ports", type=int, nargs=2, metavar=("N1", "N2"), required=True, help="Диапазон портов")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.host)
    except Exception:
        print("Неверный адрес!")
        sys.exit(1)

    start_port, end_port = args.ports
    ports = range(start_port, end_port + 1)

    results_tcp = []
    results_udp = []

    with ThreadPoolExecutor(max_workers=100) as executor:
        future_to_port = {}
        if args.tcp:
            for port in ports:
                future = executor.submit(scan_tcp, ip, port)
                future_to_port[future] = ("TCP", port)
        if args.udp:
            for port in ports:
                future = executor.submit(scan_udp, ip, port)
                future_to_port[future] = ("UDP", port)
        for future in as_completed(future_to_port):
            proto_type, port = future_to_port[future]
            result = future.result()
            if result:
                port_result, detected_protocol = result
                if proto_type == "TCP":
                    results_tcp.append((port_result, detected_protocol))
                else:
                    results_udp.append((port_result, detected_protocol))

    for port, proto in sorted(results_tcp):
        print(f"TCP {port} {proto}")
    for port, proto in sorted(results_udp):
        print(f"UDP {port} {proto}")

if __name__ == "__main__":
    main()
