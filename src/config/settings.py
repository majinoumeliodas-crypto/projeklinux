import os
from pathlib import Path
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()

# Base paths
BASE_DIR = Path(__file__).resolve().parent.parent.parent
STORAGE_DIR = BASE_DIR / "storage"
DB_DIR = STORAGE_DIR / "db"
LOGS_RAW_DIR = STORAGE_DIR / "logs_raw"
OUTPUT_DIR = STORAGE_DIR / "output"

# Ensure directories exist
for directory in [STORAGE_DIR, DB_DIR, LOGS_RAW_DIR, OUTPUT_DIR]:
    directory.mkdir(parents=True, exist_ok=True)

# Database
DB_PATH = os.getenv("DB_PATH", str(DB_DIR / "ids_analysis.db"))

# SSH Settings (IDS VM)
SSH_HOST = os.getenv("SSH_HOST", "192.168.1.20")
SSH_PORT = int(os.getenv("SSH_PORT", "22"))
SSH_USER = os.getenv("SSH_USER", "ubuntu")
SSH_PASSWORD = os.getenv("SSH_PASSWORD", "")
SSH_KEY_PATH = os.getenv("SSH_KEY_PATH", "")

# SSH Settings (Attacker VM – Kali Linux)
# Digunakan oleh AttackExecutor untuk menjalankan tool di Kali.
ATTACKER_SSH_HOST     = os.getenv("ATTACKER_SSH_HOST",     "192.168.1.10")
ATTACKER_SSH_PORT     = int(os.getenv("ATTACKER_SSH_PORT", "22"))
ATTACKER_SSH_USER     = os.getenv("ATTACKER_SSH_USER",     "kali")
ATTACKER_SSH_PASSWORD = os.getenv("ATTACKER_SSH_PASSWORD", "")
ATTACKER_SSH_KEY_PATH = os.getenv("ATTACKER_SSH_KEY_PATH", "")
# Jumlah retry koneksi SSH ke Kali sebelum menyerah
ATTACKER_SSH_RETRIES  = int(os.getenv("ATTACKER_SSH_RETRIES", "3"))

# Snort Settings
SNORT_LOG_PATH = os.getenv("SNORT_LOG_PATH", "/var/log/snort/alert")

# Network Mapping
ATTACKER_IP      = os.getenv("ATTACKER_IP",      "192.168.1.10")
IDS_IP           = os.getenv("IDS_IP",           "192.168.1.20")
TARGET_IP        = os.getenv("TARGET_IP",        "192.168.1.30")
INTERNAL_NETWORK = os.getenv("INTERNAL_NETWORK", "192.168.1.0/24")

# Target VM IP (digunakan AttackExecutor sebagai default fallback)
# Nilai ini bisa di-override per-experiment via scenario["Target_IP"].
TARGET_VM_IP = os.getenv("TARGET_VM_IP", "192.168.1.30")

# Wordlist paths (path di dalam Kali Linux)
WORDLIST_PASSWORDS = os.getenv("WORDLIST_PASSWORDS", "/usr/share/wordlists/rockyou.txt")
WORDLIST_DIRS      = os.getenv("WORDLIST_DIRS",      "/usr/share/wordlists/dirb/common.txt")

# Timeout per skenario serangan (detik)
ATTACK_TIMEOUT     = int(os.getenv("ATTACK_TIMEOUT",     "120"))

# Delay setelah serangan sebelum download log Snort (agar Snort sempat flush)
LOG_DOWNLOAD_DELAY = int(os.getenv("LOG_DOWNLOAD_DELAY", "3"))

# Path direktori resource file Metasploit (.rc) di Kali
MSF_RC_DIR = os.getenv("MSF_RC_DIR", "~/resources/msf")

# Thesis Configuration
PROJECT_NAME = "IDS Evaluation Framework"
THESIS_TITLE = "Implementasi Snort IDS untuk Keamanan Jaringan Berbasis Proxmox di Dinas Komunikasi dan Informatika Provinsi Sumatera Selatan"
HYPERVISOR = "Proxmox VE"
IDS_PLATFORM = "Snort"
SNORT_VERSION = "2.9.20"
RULE_VERSION = "VRT Rules 2023"
TARGET_VM = "Ubuntu Server (Web/DB)"
ATTACKER_VM = "Kali Linux"

# Data Mappings
DATA_DIR = BASE_DIR / "src" / "data"
MAPPINGS_FILE = DATA_DIR / "mappings.json"
SCENARIO_MASTER_FILE = DATA_DIR / "scenario_master.json"
RECOMMENDATION_MASTER_FILE = DATA_DIR / "recommendation_master.json"
GROUND_TRUTH_FILE = DATA_DIR / "ground_truth.csv"

