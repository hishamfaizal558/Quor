import socket
import threading
import paramiko
import time

logs = []
running = False
server_thread = None

HOST_KEY = paramiko.RSAKey.generate(2048)

class FakeSSH(paramiko.ServerInterface):
    def __init__(self, ip):
        self.ip = ip

    def check_auth_password(self, username, password):
        logs.append({
            "ip": self.ip,
            "username": username,
            "password": password,
            "time": time.strftime("%Y-%m-%d %H:%M:%S")
        })
        return paramiko.AUTH_FAILED


def honeypot_server():
    global running

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("0.0.0.0", 2222))
    sock.listen(100)

    print("[HONEYPOT] SSH honeypot listening on port 2222")

    while running:
        try:
            client, addr = sock.accept()
            attacker_ip, attacker_port = addr

            # Log connection attempt immediately
            logs.append({
                "ip": attacker_ip,
                "port": attacker_port,
                "event": "connection",
                "time": time.strftime("%Y-%m-%d %H:%M:%S")
            })

            transport = paramiko.Transport(client)
            transport.add_server_key(HOST_KEY)

            try:
                transport.start_server(server=FakeSSH(attacker_ip))
                chan = transport.accept(10)
                if chan:
                    time.sleep(3)
                    chan.close()
            except Exception as e:
                # Scanner / malformed SSH
                logs.append({
                    "ip": attacker_ip,
                    "event": "invalid_ssh",
                    "error": str(e),
                    "time": time.strftime("%Y-%m-%d %H:%M:%S")
                })

            transport.close()

        except Exception as e:
            if running:
                print("[HONEYPOT ERROR]", e)

    sock.close()



def start_honeypot():
    global running, server_thread
    if running:
        return

    running = True
    server_thread = threading.Thread(
        target=honeypot_server,
        daemon=True
    )
    server_thread.start()




def stop_honeypot():
    global running
    running = False


def get_logs():
    return logs[-50:]
