import os
import sys
import argparse
import socket
import ssl
import base64
import imghdr
from getpass import getpass

CRLF = "\r\n"

def parse_args():
    parser = argparse.ArgumentParser(
        description="Отправляет все изображения из каталога как вложения, без smtplib"
    )
    parser.add_argument('--ssl', action='store_true',
                        help="Использовать SSL/STARTTLS, если сервер поддерживает")
    parser.add_argument('-s', '--server', required=True,
                        help="SMTP-сервер в формате host[:порт] (порт по умолчанию 25)")
    parser.add_argument('-t', '--to', required=True, help="Адрес получателя")
    parser.add_argument('-f', '--from', dest='from_addr', default="<>",
                        help="Адрес отправителя")
    parser.add_argument('--subject', default="Happy pictures",
                        help="Тема письма")
    parser.add_argument('--auth', action='store_true',
                        help="Запрашивать логин/пароль")
    parser.add_argument('-v', '--verbose', action='store_true',
                        help="Показывать SMTP-протокол")
    parser.add_argument('-d', '--directory', default='.',
                        help="Каталог с изображениями")
    return parser.parse_args()

def collect_images(directory):
    images = []
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        if not os.path.isfile(path):
            continue
        if imghdr.what(path) in ('jpeg','png','gif','bmp','tiff'):
            images.append(path)
    return images

def makemsg(from_addr, to_addr, subject, image_paths):
    boundary = "BOUNDARY_" + base64.urlsafe_b64encode(os.urandom(12)).decode('ascii')
    lines = [
        f"From: {from_addr}",
        f"To: {to_addr}",
        f"Subject: {subject}",
        "MIME-Version: 1.0",
        f'Content-Type: multipart/mixed; boundary="{boundary}"',
        ""
    ]

    lines += [
        f"--{boundary}",
        'Content-Type: text/plain; charset="utf-8"',
        "Content-Transfer-Encoding: 7bit",
        "",
        "Смотрите прикреплённые изображения.",
        ""
    ]

    for path in image_paths:
        with open(path, "rb") as f:
            data = f.read()
        img_type = imghdr.what(None, data)
        filename = os.path.basename(path)
        b64 = base64.b64encode(data).decode('ascii')
        lines += [
            f"--{boundary}",
            f'Content-Type: image/{img_type}; name="{filename}"',
            "Content-Transfer-Encoding: base64",
            f'Content-Disposition: attachment; filename="{filename}"',
            ""
        ]
        for i in range(0, len(b64), 76):
            lines.append(b64[i:i+76])
        lines.append("")
    lines += [f"--{boundary}--", ""]
    return CRLF.join(lines).encode("utf-8")

def recv_response(sock):
    data = b""
    while True:
        chunk = sock.recv(1024)
        if not chunk:
            break
        data += chunk
        parts = data.split(b"\r\n")
        if len(parts) > 1 and len(parts[-2])>=4 and parts[-2][:3].isdigit() and parts[-2][3:4]==b" ":
            break
    return data.decode('ascii', errors='replace')

def send_cmd(sock, cmd, verbose=False, check_code=True):
    if verbose:
        print(">>>", cmd)
    sock.sendall((cmd + CRLF).encode("ascii"))
    resp = recv_response(sock)
    if verbose:
        for line in resp.splitlines():
            print("<<<", line)
    if check_code:
        code = resp[:3]
        if not (code.startswith('2') or code.startswith('3')):
            print(f"SMTP error after `{cmd}`: {resp.strip()}", file=sys.stderr)
            sys.exit(1)
    return resp

def parse_esmtp_features(ehlo_resp):
    feats = set()
    for line in ehlo_resp.splitlines():
        if len(line) >= 4 and line[:3].isdigit():
            feat = line[4:].strip().split()[0]
            feats.add(feat.upper())
    return feats

def main():
    args = parse_args()
    host, port_s = (args.server.split(":",1) + ["25"])[:2]
    port = int(port_s)

    images = collect_images(args.directory)
    if not images:
        print(f"В каталоге '{args.directory}' нет изображений.", file=sys.stderr)
        sys.exit(1)

    raw = makemsg(args.from_addr, args.to, args.subject, images)
    total_size = len(raw)

    try:
        sock = socket.create_connection((host, port))
    except Exception as e:
        print("Не удалось подключиться к SMTP-серверу:", e, file=sys.stderr)
        sys.exit(1)

    banner = recv_response(sock)
    if not banner.startswith("220"):
        print("Неправильное приветствие сервера:", banner.strip(), file=sys.stderr)
        sock.close()
        sys.exit(1)

    if args.ssl and port == 465:
        ctx = ssl.create_default_context()
        sock = ctx.wrap_socket(sock, server_hostname=host)
        eh = send_cmd(sock, f"EHLO {socket.gethostname()}", args.verbose)
    else:
        eh = send_cmd(sock, f"EHLO {socket.gethostname()}", args.verbose)
        if args.ssl and "STARTTLS" in eh:
            send_cmd(sock, "STARTTLS", args.verbose)
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=host)
            eh = send_cmd(sock, f"EHLO {socket.gethostname()}", args.verbose)

    feats = parse_esmtp_features(eh)
    size_ok = any(f.startswith("SIZE") for f in feats)
    pipelining = "PIPELINING" in feats

    if args.auth:
        username = input("Имя пользователя: ")
        password = getpass("Пароль: ")
        send_cmd(sock, "AUTH LOGIN", args.verbose)
        send_cmd(sock, base64.b64encode(username.encode()).decode(), args.verbose)
        send_cmd(sock, base64.b64encode(password.encode()).decode(), args.verbose)

    if pipelining:
        mail_cmd = f"MAIL FROM:<{args.from_addr}>"
        if size_ok:
            mail_cmd += f" SIZE={total_size}"
        rcpt_cmd = f"RCPT TO:<{args.to}>"
        cmds = [mail_cmd, rcpt_cmd, "DATA"]
        buf = "".join(cmd + CRLF for cmd in cmds)
        sock.sendall(buf.encode("ascii"))
        if args.verbose:
            for c in cmds:
                print(">>>", c)
        for name in ("MAIL", "RCPT", "DATA"):
            resp = recv_response(sock)
            if args.verbose:
                for line in resp.splitlines():
                    print("<<<", line)
            code = resp[:3]
            if not (code.startswith('2') or code.startswith('3')):
                print(f"Ошибка на этапе {name}: {resp.strip()}", file=sys.stderr)
                sys.exit(1)
    else:
        mail_cmd = f"MAIL FROM:<{args.from_addr}>"
        if size_ok:
            mail_cmd += f" SIZE={total_size}"
        send_cmd(sock, mail_cmd, args.verbose)
        send_cmd(sock, f"RCPT TO:<{args.to}>", args.verbose)
        send_cmd(sock, "DATA", args.verbose)

    safe_raw = raw.replace(b"\r\n.", b"\r\n..")
    sock.sendall(safe_raw + b"\r\n.\r\n")
    final = recv_response(sock)
    if args.verbose:
        for line in final.splitlines():
            print("<<<", line)
    if not final.startswith("2"):
        print("Ошибка при отправке тела письма:", final.strip(), file=sys.stderr)
        sock.close()
        sys.exit(1)

    send_cmd(sock, "QUIT", args.verbose)
    sock.close()
    print("Письмо успешно отправлено.")

if __name__ == "__main__":
    main()
