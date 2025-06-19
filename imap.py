import socket
import ssl
import argparse
import getpass
import sys
import re
import email
from email.header import decode_header
from rich.console import Console
from rich.table import Table

def decode_header_value(value):
    if not value:
        return ''
    parts = decode_header(value)
    decoded = []
    for fragment, encoding in parts:
        if isinstance(fragment, bytes):
            try:
                decoded.append(fragment.decode(encoding or 'utf-8', errors='replace'))
            except LookupError:
                decoded.append(fragment.decode('utf-8', errors='replace'))
        else:
            decoded.append(fragment)
    return ''.join(decoded)

def quote_str(s):
    return '"' + s.replace('\\', '\\\\').replace('"', '\\"') + '"'

def parse_server(server_arg):
    if ':' in server_arg:
        host, port_str = server_arg.split(':', 1)
        try:
            port = int(port_str)
        except ValueError:
            print(f"Неверный порт: {port_str}", file=sys.stderr)
            sys.exit(1)
    else:
        host = server_arg
        port = None
    return host, port

def send_cmd(wfile, tag, cmd):
    line = f"{tag} {cmd}\r\n".encode('utf-8')
    wfile.write(line)
    wfile.flush()

def read_response(rfile, tag):
    responses = []
    literal_re = re.compile(br'\{(\d+)\}\r\n$')
    while True:
        line = rfile.readline()
        if not line:
            break
        responses.append(('line', line))
        m = literal_re.search(line)
        if m:
            size = int(m.group(1))
            literal = rfile.read(size)
            rfile.read(2)
            responses.append(('literal', literal))
        if line.startswith(tag.encode('utf-8')):
            break
    return responses

def main():
    parser = argparse.ArgumentParser(
        description="Получить информацию о письмах через IMAP"
    )
    parser.add_argument(
        '--ssl', action='store_true',
        help='Использовать SSL (порт 993, иначе по умолчанию 143)'
    )
    parser.add_argument(
        '-s', '--server', required=True,
        help='IMAP сервер host[:port]'
    )
    parser.add_argument(
        '-n', metavar='N', type=int, nargs='+',
        help='Диапазон номеров писем N1 [N2] (по умолчанию все)'
    )
    parser.add_argument(
        '-u', '--user', required=True,
        help='Имя пользователя'
    )
    args = parser.parse_args()

    password = getpass.getpass('Пароль: ')

    host, port = parse_server(args.server)
    port = port or (993 if args.ssl else 143)
    sock = socket.create_connection((host, port))
    if args.ssl:
        context = ssl.create_default_context()
        sock = context.wrap_socket(sock, server_hostname=host)
    rfile = sock.makefile('rb')
    wfile = sock.makefile('wb')

    greeting = rfile.readline()

    tag_counter = 1
    tag = f"A{tag_counter:04d}"
    send_cmd(wfile, tag, f"LOGIN {quote_str(args.user)} {quote_str(password)}")
    resp = read_response(rfile, tag)
    ok = any(
        line.startswith(tag.encode()) and b"OK" in line
        for _, line in resp
    )
    if not ok:
        sys.exit("Ошибка LOGIN")

    tag_counter += 1
    tag = f"A{tag_counter:04d}"
    send_cmd(wfile, tag, "SELECT INBOX")
    resp = read_response(rfile, tag)
    ok = any(
        line.startswith(tag.encode()) and b"OK" in line
        for _, line in resp
    )
    if not ok:
        sys.exit("Не удалось выбрать INBOX")

    #собираем все uid-шники
    tag_counter += 1
    tag = f"A{tag_counter:04d}"
    send_cmd(wfile, tag, "SEARCH ALL")
    resp = read_response(rfile, tag)
    all_ids = []
    for typ, line in resp:
        if typ == 'line' and line.startswith(b"* SEARCH"):
            parts = line.strip().split()[2:]
            all_ids = [p.decode('utf-8') for p in parts]
    if not all_ids:
        print("Письма не найдены.", file=sys.stderr)
        sys.exit(0)

    if args.n:
        n1 = args.n[0]
        n2 = args.n[1] if len(args.n) > 1 else n1
        all_ids = [mid for mid in all_ids if n1 <= int(mid) <= n2]
        if not all_ids:
            print("В указанном диапазоне писем нет.", file=sys.stderr)
            sys.exit(0)

    max_uid = -1
    for id in all_ids:
        int_id = int(id)
        if int_id > max_uid:
            max_uid = int_id

    all_ids = sorted(all_ids, key=int, reverse=True)

    #для каждого письма fetch
    rows = []
    for mid in all_ids:
        tag_counter += 1
        tag = f"A{tag_counter:04d}"
        send_cmd(wfile, tag, f"FETCH {mid} (RFC822)")
        resp = read_response(rfile, tag)

        raw = b''
        for typ, data in resp:
            if typ == 'literal':
                raw = data
                break
        if not raw:
            print(f"Не удалось получить тело письма {mid}", file=sys.stderr)
            continue

        size = len(raw)
        msg = email.message_from_bytes(raw)

        to_val      = decode_header_value(msg.get('To'))
        from_val    = decode_header_value(msg.get('From'))
        subject_val = decode_header_value(msg.get('Subject'))
        date_val    = decode_header_value(msg.get('Date'))

        #подсчёт вложений
        attach_count = 0
        attach_list = []
        for part in msg.walk():
            if part.is_multipart():
                continue
            filename = part.get_filename()
            if filename:
                attach_count += 1
                name = decode_header_value(filename)
                payload = part.get_payload(decode=True) or b''
                attach_list.append(f"{name} ({len(payload)} bytes)")
        attachments = f"{attach_count}" + (": " + "; ".join(attach_list) if attach_list else "")

        rows.append([
            str(max_uid - int(mid) + 1),
            to_val,
            from_val,
            subject_val,
            date_val,
            str(size),
            attachments
        ])

    #rich
    console = Console()
    table = Table(
        show_header=True,
        header_style="bold white",
        show_lines=True
    )

    table.add_column("№", width=6, style="dim")
    table.add_column("Кому", width=20, overflow="fold")
    table.add_column("От кого", width=20, overflow="fold")
    table.add_column("Тема", width=30, overflow="fold")
    table.add_column("Дата", width=25)
    table.add_column("Размер", width=8, justify="right")
    table.add_column("Вложения", width=30, overflow="fold")

    for row in rows:
        table.add_row(*row)

    console.print(table)

    tag_counter += 1
    tag = f"A{tag_counter:04d}"
    send_cmd(wfile, tag, "LOGOUT")
    rfile.close()
    wfile.close()
    sock.close()

if __name__ == '__main__':
    main()
