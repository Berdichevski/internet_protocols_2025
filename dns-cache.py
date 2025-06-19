import argparse
import socket
import threading
import struct
import time
import pickle
import os
import signal
import sys

# Путь к файлу кеша
CACHE_FILE = 'cache.pkl'

# Кэш хранится в виде { (qname, qtype): (record, timestamp) }
cache = {}
cache_lock = threading.Lock()

# Таймаут при запросе к форвардеру
FORWARD_TIMEOUT = 0.5

# Словарь кодов типов записей DNS
QTYPE_MAP = {1: 'A', 2: 'NS', 5: 'CNAME', 6: 'SOA', 12: 'PTR', 15: 'MX', 16: 'TXT', 28: 'AAAA'}


def load_cache():
    """Загружает кеш из файла CACHE_FILE, если он существует."""
    global cache
    if os.path.exists(CACHE_FILE):
        try:
            with open(CACHE_FILE, 'rb') as f:
                cache = pickle.load(f)
                print(f"Loaded cache from {CACHE_FILE}, {len(cache)} entries")
        except Exception as e:
            print(f"Failed to load cache: {e}")
            cache = {}


def save_cache():
    """Сохраняет текущий кеш в файл CACHE_FILE."""
    with cache_lock:
        try:
            with open(CACHE_FILE, 'wb') as f:
                pickle.dump(cache, f)
        except Exception as e:
            print(f"Failed to save cache: {e}")


def graceful_exit(signum, frame):
    """Обработчик сигнала для аккуратного завершения."""
    print("\nShutting down, saving cache...")
    save_cache()
    sys.exit(0)


# Регистрируем обработчик SIGINT/SIGTERM
signal.signal(signal.SIGINT, graceful_exit)
signal.signal(signal.SIGTERM, graceful_exit)


def build_name(name):
    parts = name.split('.')
    res = b''
    for p in parts:
        res += struct.pack('!B', len(p)) + p.encode()
    return res + b'\x00'


def parse_question(data, offset):
    qname, offset = parse_name(data, offset)
    qtype, qclass = struct.unpack_from('>HH', data, offset)
    offset += 4
    return (qname, qtype), offset


def parse_rr(data, offset):
    name, offset = parse_name(data, offset)
    rtype, rclass, ttl, rdlength = struct.unpack_from('>HHIH', data, offset)
    offset += 10
    rdata = data[offset:offset+rdlength]
    offset += rdlength
    return {'name': name, 'type': rtype, 'clas': rclass, 'ttl': ttl, 'rdata': rdata}, offset


def parse_name(data, offset):
    labels = []
    while True:
        length = data[offset]
        # указатель
        if length & 0xC0 == 0xC0:
            pointer = struct.unpack_from('>H', data, offset)[0] & 0x3FFF
            offset += 2
            offset = pointer
            continue
        if length == 0:
            offset += 1
            break
        offset += 1
        labels.append(data[offset:offset+length].decode())
        offset += length
    return '.'.join(labels), offset


def build_rr(rr):
    packed = struct.pack('>H', 0xC00C)
    packed += struct.pack('>HHI', rr['type'], rr['clas'], rr['ttl'])
    packed += struct.pack('>H', len(rr['rdata']))
    packed += rr['rdata']
    return packed


def handle_request(data, addr, sock, forwarder):
    try:
        tid, flags, qdcount, ancount, nscount, arcount = struct.unpack_from('>HHHHHH', data, 0)
    except struct.error:
        return

    question, offset = parse_question(data, 12)
    qname, qtype = question
    key = (qname, qtype)
    source = 'cache'
    entry = None

    # Проверка кеша
    with cache_lock:
        if key in cache:
            rec, ts = cache[key]
            elapsed = int(time.time() - ts)
            valid = True
            for section in ('answers', 'authorities', 'additionals'):
                for rr in rec[section]:
                    if rr['ttl'] <= elapsed:
                        valid = False
                        break
                if not valid:
                    break
            if valid:
                entry = {
                    'header_flags': 0x8180,
                    'question': rec['question'],
                    'answers': [], 'authorities': [], 'additionals': []
                }
                for section in ('answers', 'authorities', 'additionals'):
                    for rr in rec[section]:
                        new_rr = rr.copy()
                        new_rr['ttl'] = rr['ttl'] - elapsed
                        entry[section].append(new_rr)
            else:
                # Удаляем устаревшую запись и сохраняем кеш
                del cache[key]
                save_cache()

    if not entry:
        source = 'forwarder'
        local_ip, local_port = sock.getsockname()
        if forwarder[0] in ('127.0.0.1', local_ip) and forwarder[1] == local_port:
            resp = struct.pack('>HHHHHH', tid, 0x8002, 1, 0, 0, 0) + data[12:]
            sock.sendto(resp, addr)
            print(f"{addr[0]}, {QTYPE_MAP.get(qtype, qtype)}, {qname}, {source}")
            return
        try:
            fsock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            fsock.settimeout(FORWARD_TIMEOUT)
            fsock.sendto(data, forwarder)
            resp_data, _ = fsock.recvfrom(4096)

            _, rflags, _, an, ns, ar = struct.unpack_from('>HHHHHH', resp_data, 0)
            off = 12
            _, off = parse_question(resp_data, off)
            new_entry = {'header_flags': rflags, 'question': question,
                         'answers': [], 'authorities': [], 'additionals': []}
            for _ in range(an):
                rr, off = parse_rr(resp_data, off)
                new_entry['answers'].append(rr)
            for _ in range(ns):
                rr, off = parse_rr(resp_data, off)
                new_entry['authorities'].append(rr)
            for _ in range(ar):
                rr, off = parse_rr(resp_data, off)
                new_entry['additionals'].append(rr)

            with cache_lock:
                cache[key] = (new_entry, time.time())
                save_cache()

            sock.sendto(resp_data, addr)
            print(f"{addr[0]}, {QTYPE_MAP.get(qtype, qtype)}, {qname}, {source}")
            return
        except Exception:
            resp = struct.pack('>HHHHHH', tid, 0x8002, 1, 0, 0, 0) + data[12:]
            sock.sendto(resp, addr)
            print(f"{addr[0]}, {QTYPE_MAP.get(qtype, qtype)}, {qname}, {source}")
            return

    # Ответ из кеша
    pkt = struct.pack('>HHHHHH', tid, entry['header_flags'], 1,
                      len(entry['answers']), len(entry['authorities']), len(entry['additionals']))
    pkt += build_name(qname) + struct.pack('>HH', qtype, 1)
    for section in ('answers', 'authorities', 'additionals'):
        for rr in entry[section]:
            pkt += build_rr(rr)
    sock.sendto(pkt, addr)
    print(f"{addr[0]}, {QTYPE_MAP.get(qtype, qtype)}, {qname}, {source}")


def serve(port, forwarder):
    load_cache()
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(('', port))
    print(f"DNS caching server started on port {port}")
    while True:
        data, addr = sock.recvfrom(512)
        threading.Thread(target=handle_request, args=(data, addr, sock, forwarder), daemon=True).start()


def parse_args():
    parser = argparse.ArgumentParser(description='Caching DNS server with persistence')
    parser.add_argument('-p', '--port', type=int, default=53, help='UDP-порт для прослушивания')
    parser.add_argument('-f', '--forwarder', default='8.8.8.8:53', help='Адрес форвардера host[:port]')
    return parser.parse_args()


def make_forwarder(fwd):
    if ':' in fwd:
        host, port = fwd.rsplit(':', 1)
        return (socket.gethostbyname(host), int(port))
    return (socket.gethostbyname(fwd), 53)


if __name__ == '__main__':
    args = parse_args()
    fwd = make_forwarder(args.forwarder)
    serve(args.port, fwd)
