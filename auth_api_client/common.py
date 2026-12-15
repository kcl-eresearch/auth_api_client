import datetime
import json
import os
import psutil
import requests
import sys
import syslog
import time
import yaml
from auth_api_client import config

def load_config():
    try:
        with open("/etc/auth_api_client.yaml") as fh:
            config.config = yaml.safe_load(fh)
    except Exception as e:
        sys.exit(f"Failed loading config: {e}")

    return config

def log_error(message):
    syslog.syslog(syslog.LOG_ERR | syslog.LOG_AUTHPRIV, message)
    sys.stderr.write(f"{message}\n")

def log_info(message):
    syslog.syslog(syslog.LOG_INFO | syslog.LOG_AUTHPRIV, message)

def get_remote_ip():
    ppid = os.getppid()
    p_sshd = psutil.Process(ppid)
    p_exe = p_sshd.exe()
    if p_exe not in ["/usr/sbin/sshd", "/usr/libexec/openssh/sshd-session"]:
        log_error("Parent process is not sshd, but %s" % p_exe)
        return None

    remote_ip = None
    for conn in psutil.net_connections(kind="tcp"):
        if conn.laddr[1] == 22 and conn.status == psutil.CONN_ESTABLISHED:
            proc = psutil.Process(conn.pid)
            if proc.ppid() == ppid and proc.username() == "sshd":
                remote_ip = conn.raddr[0]
                break

    if not remote_ip:
        log_error("Cannot determine remote IP address")
        return None

    return remote_ip

def get_ssh_keys(username, remote_ip, mfa_required=False):
    if mfa_required:
        url = f"https://{config.config['host']}/api/v{config.API_VERSION}/ssh_auth/{username}/{remote_ip}"
        timeout = time.time() + config.config["timeout"]
        log_info("Processing auth request: %s" % json.dumps({"username": username, "remote_ip": remote_ip, "pid": os.getpid()}))
        while time.time() < timeout:
            try:
                r = requests.get(url, auth=(config.config["username"], config.config["password"]))
                if r.status_code == 200:
                    try:
                        response = r.json()
                        if response["status"] == "OK":
                            if response["result"] == "ACCEPT":
                                log_info(f"Accepting authentication for {username} from {remote_ip}: {len(response['keys'])} keys")
                                return response["keys"]

                            if response["result"] == "REJECT":
                                log_info(f"Rejecting authentication for {username} from {remote_ip}: {response['reason']}")
                                return []

                            if response["result"] == "PENDING":
                                pass
                            else:
                                log_error(f"Unexpected result from {url}: {e}")
                    except Exception as e:
                        log_error(f"Failed decoding response from {url}: {e}")
                        log_error("Response was:")
                        log_error(r.text)
                elif r.status_code == 451:
                    log_info(f"Rejecting authentication for {username} from {remote_ip}: {response['reason']}")
                    return []
                else:
                    log_error(f"Unexpected HTTP status fetching {url}: {r.status_code}")
            except Exception as e:
                log_error(f"Failed fetching {url}: {e}")

            time.sleep(2)

        log_info(f"Rejecting authentication for {username} from {remote_ip}: timeout")
        return []
    else:
        url = f"https://{config.config['host']}/api/v{config.API_VERSION}/ssh_auth_no_mfa/{username}/{remote_ip}"
        try:
            r = requests.get(url, auth=(config.config["username"], config.config["password"]))
            if r.status_code == 200:
                try:
                    response = r.json()
                    if response["status"] == "OK":
                        if "keys" in response:
                            log_info(f"Accepting authentication for {username} from {remote_ip}: {len(response['keys'])} keys")
                            return response["keys"]
                        else:
                            log_info(f"Rejecting authentication for {username} from {remote_ip}: {response['reason']}")
                            return []

                    log_error(f"Unexpected status from {url}: {response['status']}")
                    return []
                except Exception as e:
                    log_error(f"Failed decoding response from {url}: {e}")
                    log_error("Response was:")
                    log_error(r.text)
            elif r.status_code == 451:
                log_info(f"Rejecting authentication for {username} from {remote_ip}: {response['reason']}")
                return []
            else:
                log_error(f"Unexpected HTTP status fetching {url}: {r.status_code}")
                return []
        except Exception as e:
            log_error(f"Failed fetching {url}: {e}")
            return []

def heading(string):
    print("%s\n%s" % (string, "=" * len(string)))

def format_ts(timestamp):
    return datetime.datetime.fromtimestamp(timestamp).strftime('%Y-%m-%d %H:%M:%S')

def get_ssh_key_extra_options(ssh_key):
    if ssh_key["extra_options"] == None:
        return {}
    return json.loads(ssh_key["extra_options"])
