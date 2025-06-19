import socket
import struct
import time
import re

def query_whois(target):
    port = 43
    # Сначала запрашиваем у IANA, чтобы определить региональный whois-сервер
    try:
        s = socket.create_connection(("whois.iana.org", port), timeout=5)
        s.sendall(target.encode("utf-8") + b"\n")
        response = b""
        while True:
            data = s.recv(4096)
            if not data:
                break
            response += data
        s.close()
        response = response.decode("utf-8", errors="ignore")
    except Exception as e:
        return f"Ошибка IANA: {e}"

    refer_match = re.search(r"(?i)refer:\s+(\S+)", response)
    if refer_match:
        whois_server = refer_match.group(1)
    else:
        # если не найдено, используем RIPE в качестве запасного варианта
        whois_server = "whois.iana.org"

    try:
        s = socket.create_connection((whois_server, port), timeout=5)
        s.sendall(target.encode("utf-8") + b"\n")
        response = b""
        while True:
            data = s.recv(4096)
            if not data:
                break
            response += data
        s.close()
        response = response.decode("utf-8", errors="ignore")
        return parse_whois_response(response)
    except Exception as e:
        return f"Ошибка {whois_server}: {e}"

def parse_whois_response(response):
    # Убираем лишние пробелы
    cleaned_response = re.sub(r"\s+", " ", response).strip()

    # Извлекаем пары ключ:значение
    matches = re.findall(r"(\S+):\s*(.+?)\s*(?=\S+:|$)", cleaned_response)
    info = {}
    for key, value in matches:
        if key in ('netname', 'origin', 'country'):
            info[key] = value
    if info:
        netname = info.get('netname')
        origin = info.get('origin', '')
        origin = re.sub(r'^as', '', origin, flags=re.IGNORECASE)
        country = info.get('country')
        if country == "EU # Country is really world wide":
            return f"{netname}, {origin}"
        if origin == '':
            return f"{netname}, {country}"
        return f"{netname}, {origin}, {country}"

def checksum(source_string):
    # нагугленный алгоритм вычисления контрольной суммы ICMP
    sum = 0
    count_to = (len(source_string) // 2) * 2
    count = 0
    while count < count_to:
        this_val = source_string[count + 1] * 256 + source_string[count]
        sum += this_val
        sum &= 0xffffffff
        count += 2

    if count_to < len(source_string):
        sum += source_string[-1]
        sum &= 0xffffffff

    sum = (sum >> 16) + (sum & 0xffff)
    sum += (sum >> 16)
    answer = ~sum
    answer &= 0xffff
    answer = (answer >> 8) | ((answer << 8) & 0xff00)
    return answer

def create_icmp_packet(id, seq):
    header = struct.pack('bbHHh', 8, 0, 0, id, seq)
    data = b'Hello'
    checksum_val = checksum(header + data)
    header = struct.pack('bbHHh', 8, 0, socket.htons(checksum_val), id, seq)
    return header + data

def traceroute(target, max_hops=40):
    try:
        dest_addr = socket.gethostbyname(target)
        if __import__('ipaddress').ip_address(dest_addr).is_private:
            print ("Can not trace route to local IP!")
            return
    except socket.gaierror:
        print(f"{target} is invalid")
        return

    for ttl in range(1, max_hops + 1):
        try:
            icmp_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
        except PermissionError:
            print("Недостаточно прав для выполнения операции")
            return
        icmp_socket.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, ttl)
        icmp_socket.settimeout(1)

        packet_id = int((id(ttl) * time.time()) % 65535)
        packet = create_icmp_packet(packet_id, 1)

        icmp_socket.sendto(packet, (dest_addr, 1))

        try:
            recv_packet, addr = icmp_socket.recvfrom(1024)
            ip_str = addr[0]
            try:
                if __import__('ipaddress').ip_address(ip_str).is_private:
                    info = "local"
                else:
                    info = query_whois(ip_str)
            except ValueError:
                info = query_whois(ip_str)
            print(f"{ttl}. {ip_str}\r\n{info}\r\n")
            if ip_str == dest_addr:
                break
        except socket.timeout:
            print(f"{ttl}. *\r\n")
        finally:
            icmp_socket.close()

if __name__ == '__main__':
    target = input('Enter domain or IP: ')
    traceroute(target)
