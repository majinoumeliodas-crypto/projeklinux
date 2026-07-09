import paramiko
import os
from pathlib import Path
from src.services.logger import logger
from src.config.settings import SSH_HOST, SSH_PORT, SSH_USER, SSH_PASSWORD, SSH_KEY_PATH, SNORT_LOG_PATH, LOGS_RAW_DIR

class SSHClientManager:
    def __init__(self):
        self.host = SSH_HOST
        self.port = SSH_PORT
        self.user = SSH_USER
        self.password = SSH_PASSWORD
        self.key_path = SSH_KEY_PATH
        self.client = None

    def connect(self):
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            if self.key_path and os.path.exists(self.key_path):
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.user,
                    key_filename=self.key_path
                )
                logger.info(f"Connected to {self.host} via SSH Key.")
            else:
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.user,
                    password=self.password
                )
                logger.info(f"Connected to {self.host} via Password.")
        except Exception as e:
            logger.error(f"SSH Connection failed: {e}")
            raise e

    def download_snort_logs(self, remote_path=SNORT_LOG_PATH, local_filename="alert"):
        if not self.client:
            self.connect()
        
        local_path = LOGS_RAW_DIR / local_filename
        
        try:
            sftp = self.client.open_sftp()
            logger.info(f"Downloading {remote_path} to {local_path}...")
            sftp.get(remote_path, str(local_path))
            sftp.close()
            logger.info("Download completed successfully.")
            return str(local_path)
        except Exception as e:
            logger.error(f"Failed to download Snort log: {e}")
            return None

    def isolate_snort_log(self, exp_id: str) -> str:
        """
        Isolasi log Snort per-experiment agar alert tidak tercampur antar skenario.

        Langkah yang dilakukan di IDS VM:
          1. Salin /var/log/snort/alert   →  /var/log/snort/alert_{exp_id}
          2. Truncate /var/log/snort/alert (kosongkan untuk experiment berikutnya)

        Args:
            exp_id: ID experiment (e.g. "ID-001", "EXP-042") — digunakan sebagai
                    suffix nama file terisolasi.

        Returns:
            Remote path file terisolasi (untuk dipakai oleh download_snort_logs()).
            Jika gagal, kembalikan SNORT_LOG_PATH asli sebagai fallback.
        """
        if not self.client:
            self.connect()

        # Bersihkan karakter yang tidak aman dari exp_id agar aman sebagai nama file
        safe_id = "".join(c if c.isalnum() or c in "-_" else "_" for c in str(exp_id))
        remote_dir   = SNORT_LOG_PATH.rsplit("/", 1)[0]  # e.g. /var/log/snort
        isolated_path = f"{remote_dir}/alert_{safe_id}"

        try:
            # Copy alert → alert_{exp_id}, lalu truncate alert asli
            cmd = (
                f"sudo cp {SNORT_LOG_PATH} {isolated_path} && "
                f"sudo truncate -s 0 {SNORT_LOG_PATH}"
            )
            _, stdout, stderr = self.client.exec_command(cmd)
            exit_code = stdout.channel.recv_exit_status()

            if exit_code == 0:
                logger.info(
                    f"[IDS] Log isolated: {isolated_path} | "
                    f"Original alert truncated."
                )
                return isolated_path
            else:
                err = stderr.read().decode("utf-8", errors="replace").strip()
                logger.warning(
                    f"[IDS] isolate_snort_log failed (exit={exit_code}): {err}. "
                    "Falling back to original alert path."
                )
                return SNORT_LOG_PATH

        except Exception as e:
            logger.error(f"[IDS] isolate_snort_log error: {e}. Falling back.")
            return SNORT_LOG_PATH

    def close(self):
        if self.client:
            self.client.close()
            logger.info("SSH connection closed.")

