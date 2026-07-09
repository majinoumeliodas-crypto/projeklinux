"""
attack_executor.py
==================
Modul untuk mengeksekusi skenario serangan secara otomatis dari Attacker VM (Kali Linux)
melalui SSH menggunakan paramiko.exec_command().

Prinsip utama:
- AttackExecutor TIDAK membuat skenario sendiri.
- Semua parameter (Category, Tool, Target_IP, Username, Module, dll.) berasal dari
  scenario dictionary yang sudah ada di experiment JSON.
- Tidak ada hardcode selain default fallback dari settings.py.
- Tidak raise exception — jika tool gagal, dikembalikan AttackResult(success=False).
- SSH ke Kali terbuka SEKALI di __init__, ditutup di close() setelah semua experiment.
"""

import time
import socket
import threading
from dataclasses import dataclass

import paramiko

from src.services.logger import logger
from src.config.settings import (
    ATTACKER_SSH_HOST,
    ATTACKER_SSH_PORT,
    ATTACKER_SSH_USER,
    ATTACKER_SSH_PASSWORD,
    ATTACKER_SSH_KEY_PATH,
    ATTACKER_SSH_RETRIES,
    TARGET_VM_IP,
    WORDLIST_PASSWORDS,
    WORDLIST_DIRS,
    ATTACK_TIMEOUT,
    MSF_RC_DIR,
)


# ---------------------------------------------------------------------------
# AttackResult
# ---------------------------------------------------------------------------

@dataclass
class AttackResult:
    """
    Objek hasil eksekusi serangan.

    Attributes:
        success  : True jika tool berhasil dijalankan tanpa error fatal.
        tool     : Nama tool yang digunakan (Hydra, Gobuster, dsb.).
        command  : Command string yang dieksekusi di Kali.
        stdout   : Output standar dari tool.
        stderr   : Output error dari tool.
        duration : Durasi eksekusi dalam detik.
    """
    success:  bool
    tool:     str
    command:  str
    stdout:   str
    stderr:   str
    duration: float

    def to_dict(self) -> dict:
        """Kembalikan representasi dict untuk kompatibilitas dengan pipeline lama."""
        return {
            "success":  self.success,
            "tool":     self.tool,
            "command":  self.command,
            "stdout":   self.stdout,
            "stderr":   self.stderr,
            "duration": self.duration,
        }


# ---------------------------------------------------------------------------
# AttackExecutor
# ---------------------------------------------------------------------------

class AttackExecutor:
    """
    Executor skenario serangan melalui SSH ke Attacker VM (Kali Linux).

    Koneksi SSH dibuka satu kali di __init__() dan ditutup di close().
    Setiap method membaca parameter dari scenario dict — tidak ada hardcode.
    """

    def __init__(self):
        self.client: paramiko.SSHClient | None = None
        self._connect_with_retry()

    # ------------------------------------------------------------------
    # Koneksi SSH
    # ------------------------------------------------------------------

    def _connect_with_retry(self):
        """
        Buka koneksi SSH ke Attacker VM (Kali) dengan retry sebanyak
        ATTACKER_SSH_RETRIES kali sebelum menyerah.
        """
        retries = ATTACKER_SSH_RETRIES
        delay   = 5  # detik antar retry

        for attempt in range(1, retries + 1):
            try:
                logger.info(
                    f"[SSH-Attacker] Connecting to {ATTACKER_SSH_HOST}:{ATTACKER_SSH_PORT} "
                    f"(attempt {attempt}/{retries})..."
                )
                client = paramiko.SSHClient()
                client.set_missing_host_key_policy(paramiko.AutoAddPolicy())

                connect_kwargs: dict = {
                    "hostname": ATTACKER_SSH_HOST,
                    "port":     ATTACKER_SSH_PORT,
                    "username": ATTACKER_SSH_USER,
                    "timeout":  15,
                }

                if ATTACKER_SSH_KEY_PATH:
                    import os
                    if os.path.exists(ATTACKER_SSH_KEY_PATH):
                        connect_kwargs["key_filename"] = ATTACKER_SSH_KEY_PATH
                        logger.info("[SSH-Attacker] Using SSH key authentication.")
                    else:
                        logger.warning(
                            f"[SSH-Attacker] Key file not found: {ATTACKER_SSH_KEY_PATH}. "
                            "Falling back to password auth."
                        )
                        connect_kwargs["password"] = ATTACKER_SSH_PASSWORD
                else:
                    connect_kwargs["password"] = ATTACKER_SSH_PASSWORD

                client.connect(**connect_kwargs)
                self.client = client
                logger.info(
                    f"[SSH-Attacker] Connected to Attacker VM "
                    f"({ATTACKER_SSH_HOST}) successfully."
                )
                return

            except (paramiko.AuthenticationException,
                    paramiko.SSHException,
                    socket.timeout,
                    OSError) as e:
                logger.warning(
                    f"[SSH-Attacker] Attempt {attempt} failed: {e}"
                )
                if attempt < retries:
                    logger.info(f"[SSH-Attacker] Retrying in {delay}s...")
                    time.sleep(delay)
                else:
                    logger.error(
                        "[SSH-Attacker] All retry attempts exhausted. "
                        "AttackExecutor will operate in offline mode "
                        "(all attacks will return success=False)."
                    )
                    self.client = None

    # ------------------------------------------------------------------
    # Eksekutor internal
    # ------------------------------------------------------------------

    def _exec(self, cmd: str, tool: str, timeout: int = ATTACK_TIMEOUT) -> AttackResult:
        """
        Jalankan satu perintah di Attacker VM via paramiko.exec_command().

        Args:
            cmd     : Command string yang akan dieksekusi di Kali.
            tool    : Nama tool (untuk logging).
            timeout : Batas waktu eksekusi dalam detik.

        Returns:
            AttackResult — selalu dikembalikan, tidak pernah raise exception.
        """
        logger.info(f"[{tool}] CMD: {cmd}")
        start = time.time()

        if self.client is None:
            duration = time.time() - start
            logger.warning(f"[{tool}] No SSH connection available. Skipping.")
            return AttackResult(
                success=False,
                tool=tool,
                command=cmd,
                stdout="",
                stderr="No SSH connection to Attacker VM.",
                duration=duration,
            )

        try:
            _, stdout_stream, stderr_stream = self.client.exec_command(
                cmd, timeout=timeout
            )

            # Baca stdout dan stderr secara concurrent menggunakan threads
            # untuk menghindari deadlock jika buffer salah satu penuh.
            stdout_buf = []
            stderr_buf = []

            def _read_stdout():
                stdout_buf.append(
                    stdout_stream.read().decode("utf-8", errors="replace").strip()
                )

            def _read_stderr():
                stderr_buf.append(
                    stderr_stream.read().decode("utf-8", errors="replace").strip()
                )

            t_out = threading.Thread(target=_read_stdout, daemon=True)
            t_err = threading.Thread(target=_read_stderr, daemon=True)
            t_out.start()
            t_err.start()

            # recv_exit_status() dipanggil SEBELUM join agar channel
            # tidak menunggu thread yang menunggu EOF — hindari deadlock.
            exit_code = stdout_stream.channel.recv_exit_status()

            t_out.join(timeout=10)
            t_err.join(timeout=5)

            stdout = stdout_buf[0] if stdout_buf else ""
            stderr = stderr_buf[0] if stderr_buf else ""
            duration = time.time() - start
            success  = (exit_code == 0)

            logger.info(
                f"[{tool}] Finished | exit_code={exit_code} | "
                f"success={success} | duration={duration:.1f}s"
            )
            if stderr:
                logger.debug(f"[{tool}] stderr: {stderr[:300]}")

            return AttackResult(
                success=success,
                tool=tool,
                command=cmd,
                stdout=stdout,
                stderr=stderr,
                duration=duration,
            )

        except Exception as e:
            duration = time.time() - start
            logger.error(f"[{tool}] Execution error: {e}")
            return AttackResult(
                success=False,
                tool=tool,
                command=cmd,
                stdout="",
                stderr=str(e),
                duration=duration,
            )

    # ------------------------------------------------------------------
    # Attack methods
    # ------------------------------------------------------------------

    def run_bruteforce(self, scenario: dict) -> AttackResult:
        """
        Brute Force menggunakan Hydra.

        Parameter dibaca dari scenario:
            - Target_IP  : IP target (default: settings.TARGET_VM_IP)
            - Target     : Layanan target, e.g. "ssh", "ftp", "http" (default: "ssh")
            - Username   : Username yang diserang (default: "admin")
            - Wordlist   : Path wordlist di Kali (default: settings.WORDLIST_PASSWORDS)

        Port check (nc -z) dijalankan terlebih dahulu sebelum Hydra.
        Jika port tidak terbuka, attack di-skip agar pipeline tidak macet.
        """
        target_ip = scenario.get("Target_IP", TARGET_VM_IP)
        service   = scenario.get("Target",    "ssh").lower()
        username  = scenario.get("Username",  "admin")
        wordlist  = scenario.get("Wordlist",  WORDLIST_PASSWORDS)

        # Tentukan port default berdasarkan service
        port_map = {"ssh": 22, "ftp": 21, "http": 80, "https": 443, "telnet": 23}
        port = port_map.get(service, 22)

        # Pre-check: pastikan port terbuka sebelum Hydra berjalan
        logger.info(f"[Hydra] Pre-check port {port} on {target_ip} ...")
        port_check = self._exec(
            f"nc -z -w 5 {target_ip} {port} && echo PORT_OPEN || echo PORT_CLOSED",
            "nc",
            15,
        )
        if "PORT_CLOSED" in port_check.stdout or not port_check.success:
            logger.warning(
                f"[Hydra] Port {port} on {target_ip} is closed or unreachable. "
                "Attack SKIPPED — tidak dihitung sebagai kegagalan IDS."
            )
            return AttackResult(
                success=False,
                tool="Hydra-SKIPPED",          # Beda dari "Hydra" agar pipeline tahu ini skip
                command=f"nc -z {target_ip} {port}",
                stdout=port_check.stdout,
                stderr=f"Port {port} closed — Hydra skipped. Bukan kegagalan IDS.",
                duration=port_check.duration,
            )

        cmd = (
            f"hydra -l {username} -P {wordlist} "
            f"-f -t 4 {service}://{target_ip}"
        )

        logger.info(f"[Hydra] Starting bruteforce on {service}://{target_ip} ...")
        result = self._exec(cmd, "Hydra", ATTACK_TIMEOUT)
        logger.info(f"[Hydra] Completed. success={result.success}")
        return result

    def run_information_disclosure(self, scenario: dict) -> AttackResult:
        """
        Information Disclosure menggunakan Gobuster atau Dirb.

        Parameter dibaca dari scenario:
            - Target_IP  : IP target (default: settings.TARGET_VM_IP)
            - Tool       : "Gobuster" atau "Dirb" (default: "Gobuster")
            - Wordlist   : Path wordlist di Kali (default: settings.WORDLIST_DIRS)
        """
        target_ip = scenario.get("Target_IP", TARGET_VM_IP)
        tool      = scenario.get("Tool",      "Gobuster")
        wordlist  = scenario.get("Wordlist",  WORDLIST_DIRS)
        tool_lower = tool.lower()

        if tool_lower == "gobuster":
            # Tanpa -q agar output bisa dianalisis saat debugging
            cmd = (
                f"gobuster dir "
                f"-u http://{target_ip} "
                f"-w {wordlist} "
                f"-t 10"
            )
        else:
            # dirb dengan flag -S (silent, hanya tampilkan found results)
            cmd = f"dirb http://{target_ip} {wordlist} -S"

        logger.info(f"[{tool}] Starting information disclosure on {target_ip} ...")
        result = self._exec(cmd, tool, ATTACK_TIMEOUT)
        logger.info(f"[{tool}] Completed. success={result.success}")
        return result

    def run_system_vulnerability(self, scenario: dict) -> AttackResult:
        """
        System Vulnerability Scan menggunakan Nmap.

        Parameter dibaca dari scenario:
            - Target_IP : IP target (default: settings.TARGET_VM_IP)

        Flags: -sS (SYN scan), -sV (version), -O (OS detect), -T4 (timing)
        """
        target_ip = scenario.get("Target_IP", TARGET_VM_IP)

        # -O dihapus: OS detection memerlukan root dan sering gagal di lab environment.
        # -sS -sV -T4 sudah cukup untuk memicu alert Snort.
        cmd = f"nmap -sS -sV -T4 {target_ip}"

        logger.info(f"[Nmap] Starting vulnerability scan on {target_ip} ...")
        result = self._exec(cmd, "Nmap", ATTACK_TIMEOUT)
        logger.info(f"[Nmap] Completed. success={result.success}")
        return result

    def run_exploit_attempt(self, scenario: dict) -> AttackResult:
        """
        Exploit Attempt menggunakan Metasploit melalui resource file (.rc).

        Parameter dibaca dari scenario:
            - Target_IP : IP target (default: settings.TARGET_VM_IP)
            - Module    : Nama modul/RC file tanpa ekstensi,
                          e.g. "vsftpd", "ms17_010", "ssh_login"
                          (default: "exploit_1")

        Command: msfconsole -q -r {MSF_RC_DIR}/{module}.rc
        Tidak ada mode interaktif.
        """
        target_ip = scenario.get("Target_IP", TARGET_VM_IP)

        # Validasi eksplisit: Module wajib ada di scenario JSON.
        # Jika tidak ada, jangan diam-diam fallback ke file yang mungkin tidak ada.
        if "Module" not in scenario:
            logger.warning(
                "[Metasploit] Field 'Module' tidak ditemukan di scenario dictionary. "
                "Tambahkan field \"Module\" (e.g. \"vsftpd\", \"ms17_010\", \"ssh_login\") "
                "ke entry experiment di scenario_master.json."
            )
            return AttackResult(
                success=False,
                tool="Metasploit",
                command="",
                stdout="",
                stderr="Missing 'Module' field in scenario. RC file cannot be determined.",
                duration=0.0,
            )

        module  = scenario["Module"]
        rc_file = f"{MSF_RC_DIR}/{module}.rc"

        # Export RHOSTS sebagai environment variable agar RC file bisa membacanya
        cmd = (
            f"RHOSTS={target_ip} "
            f"msfconsole -q -r {rc_file}"
        )

        logger.info(
            f"[Metasploit] Starting exploit '{module}' against {target_ip} "
            f"using RC file: {rc_file} ..."
        )
        result = self._exec(cmd, "Metasploit", ATTACK_TIMEOUT)
        logger.info(f"[Metasploit] Completed. success={result.success}")
        return result

    def run_normal_traffic(self, scenario: dict) -> AttackResult:
        """
        Normal Traffic: HTTP (curl), SSH login, FTP upload.

        Setiap jenis traffic dijalankan terpisah dan hasilnya digabung
        sehingga debugging lebih mudah.

        Parameter dibaca dari scenario:
            - Target_IP  : IP target (default: settings.TARGET_VM_IP)
            - Username   : Username untuk SSH/FTP (default: "user")
            - Password   : Password untuk SSH/FTP (default: "password")
        """
        target_ip = scenario.get("Target_IP", TARGET_VM_IP)
        username  = scenario.get("Username",  "user")
        password  = scenario.get("Password",  "password")

        # 1. HTTP via curl
        logger.info(f"[Normal-HTTP] curl http://{target_ip} ...")
        r_http = self._exec(
            f"curl -s --max-time 10 http://{target_ip}",
            "curl",
            30,
        )

        # 2. SSH login normal (sshpass diperlukan di Kali)
        logger.info(f"[Normal-SSH] ssh {username}@{target_ip} ...")
        r_ssh = self._exec(
            (
                f"sshpass -p '{password}' "
                f"ssh -o StrictHostKeyChecking=no "
                f"-o ConnectTimeout=10 "
                f"{username}@{target_ip} "
                f"'echo NORMAL_SSH_OK && exit'"
            ),
            "ssh_login",
            30,
        )

        # 3. FTP — list direktori saja (download listing).
        # Upload sering ditolak oleh konfigurasi default FTP server;
        # cukup listing sudah menghasilkan traffic FTP untuk Snort.
        logger.info(f"[Normal-FTP] ftp list {target_ip} ...")
        r_ftp = self._exec(
            (
                f"curl -s --max-time 10 "
                f"ftp://{target_ip}/ "
                f"--user {username}:{password}"
            ),
            "ftp_list",
            30,
        )

        # Gabung hasil — setiap seksi dipisahkan dengan separator yang jelas
        sep = "\n" + "-" * 30 + "\n"
        combined_stdout = (
            f"[HTTP]{sep}{r_http.stdout}"
            f"{sep}[SSH]{sep}{r_ssh.stdout}"
            f"{sep}[FTP]{sep}{r_ftp.stdout}"
        )
        combined_stderr = " | ".join(filter(None, [
            r_http.stderr, r_ssh.stderr, r_ftp.stderr
        ]))
        total_duration = r_http.duration + r_ssh.duration + r_ftp.duration
        # Sukses jika minimal satu traffic berhasil
        success = any([r_http.success, r_ssh.success, r_ftp.success])

        logger.info(
            f"[Normal Traffic] Completed. "
            f"http={r_http.success} | ssh={r_ssh.success} | ftp={r_ftp.success}"
        )

        return AttackResult(
            success=success,
            tool="Normal Traffic",
            command="curl + ssh_login + ftp_upload",
            stdout=combined_stdout,
            stderr=combined_stderr,
            duration=total_duration,
        )

    # ------------------------------------------------------------------
    # Dispatcher utama
    # ------------------------------------------------------------------

    def run_attack(self, scenario: dict) -> AttackResult:
        """
        Dispatcher utama. Memanggil method yang sesuai berdasarkan
        scenario["Category"].

        Args:
            scenario: Dictionary experiment dari scenario_master.json.
                      Semua parameter attack diambil dari sini.

        Returns:
            AttackResult — selalu dikembalikan, tidak pernah raise exception.
        """
        category = scenario.get("Category", "").strip()

        dispatch: dict = {
            "Brute Force":            self.run_bruteforce,
            "Information Disclosure": self.run_information_disclosure,
            "System Vulnerability":   self.run_system_vulnerability,
            "Exploit Attempt":        self.run_exploit_attempt,
            "Normal Traffic":         self.run_normal_traffic,
        }

        fn = dispatch.get(category)
        if fn is None:
            logger.warning(
                f"[AttackExecutor] Unknown category: '{category}'. "
                "Returning failure result."
            )
            return AttackResult(
                success=False,
                tool="Unknown",
                command="",
                stdout="",
                stderr=f"Unknown category: '{category}'",
                duration=0.0,
            )

        logger.info(
            f"[AttackExecutor] Dispatching: category='{category}' | "
            f"tool='{scenario.get('Tool', 'N/A')}'"
        )
        return fn(scenario)

    # ------------------------------------------------------------------
    # Cleanup
    # ------------------------------------------------------------------

    def close(self):
        """Tutup koneksi SSH ke Attacker VM."""
        if self.client:
            try:
                self.client.close()
                logger.info("[SSH-Attacker] Connection to Attacker VM closed.")
            except Exception as e:
                logger.warning(f"[SSH-Attacker] Error while closing: {e}")
            finally:
                self.client = None
