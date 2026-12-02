
import os
import sys
import hashlib
import json
from pathlib import Path
from datetime import datetime

# ==================================================
# SECUREGUARD AI - SAFE FILE SCANNER
# ==================================================

SUSPICIOUS_EXTENSIONS = {
    ".bat", ".cmd", ".scr",
    ".ps1", ".vbs", ".js", ".hta"
}

SKIP_FOLDERS = {
    ".venv",
    "__pycache__",
    ".git",
    "node_modules"
}

BASE_DIR = Path(__file__).resolve().parent
DATABASE_FILE = BASE_DIR / "threat_database.json"


# ==================================================
# SHA-256 HASH CALCULATION
# ==================================================

def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    try:
        with open(file_path, "rb") as file:
            for chunk in iter(lambda: file.read(4096), b""):
                sha256.update(chunk)

        return sha256.hexdigest()

    except (PermissionError, OSError):
        return None


# ==================================================
# LOAD THREAT DATABASE
# ==================================================

def load_threat_database():
    try:
        with open(DATABASE_FILE, "r", encoding="utf-8") as file:
            database = json.load(file)

        hashes = database.get("known_threat_hashes", [])

        if not isinstance(hashes, list):
            return set()

        return {
            item.strip().lower()
            for item in hashes
            if isinstance(item, str)
            and len(item.strip()) == 64
        }

    except (OSError, json.JSONDecodeError, AttributeError):
        print("WARNING: Threat database could not be loaded.")
        return set()


# ==================================================
# FILE SCANNING
# ==================================================

def scan_folder(folder_path):

    print("=" * 55)
    print("          SECUREGUARD AI")
    print("          THREAT DETECTION SCAN")
    print("=" * 55)

    folder = Path(folder_path)

    if not folder.exists() or not folder.is_dir():
        print("Invalid folder path.")
        return

    known_hashes = load_threat_database()

    scanned_files = 0
    review_files = []
    known_threats = []
    unreadable_files = 0

    print("\n[ SCANNING FILES ]")

    for root, dirs, files in os.walk(folder):

        # Skip unnecessary folders
        dirs[:] = [
            directory for directory in dirs
            if directory.lower() not in SKIP_FOLDERS
        ]

        for file_name in files:

            file_path = Path(root) / file_name

            try:
                if file_path.is_symlink():
                    continue

                file_size = file_path.stat().st_size
                file_extension = file_path.suffix.lower()

                file_hash = calculate_sha256(file_path)

                if file_hash is None:
                    unreadable_files += 1
                    continue

                scanned_files += 1

                hash_match = file_hash in known_hashes

                extension_flag = (
                    file_extension in SUSPICIOUS_EXTENSIONS
                )

                file_info = {
                    "name": file_name,
                    "path": str(file_path),
                    "size": file_size,
                    "extension": file_extension,
                    "sha256": file_hash
                }

                # Known hash matches have highest priority
                if hash_match:

                    known_threats.append(file_info)

                # Extensions only require manual review
                elif extension_flag:

                    review_files.append(file_info)

            except (PermissionError, OSError):
                unreadable_files += 1
                continue

    # ==================================================
    # RESULTS
    # ==================================================

    print("\n[ SCAN RESULTS ]")

    print("Files scanned:", scanned_files)
    print("Known threats detected:", len(known_threats))
    print("Files requiring review:", len(review_files))
    print("Files unable to read:", unreadable_files)

    # Known threat alerts
    if known_threats:

        print("\n[ KNOWN THREAT ALERTS ]")

        for item in known_threats:

            print("-" * 50)
            print("KNOWN THREAT DETECTED:", item["name"])
            print("Location:", item["path"])
            print("SHA-256:", item["sha256"])

    # Manual review alerts
    if review_files:

        print("\n[ FILES FOR MANUAL REVIEW ]")

        for item in review_files:

            print("-" * 50)
            print("Review Required:", item["name"])
            print("Reason: Potentially executable script")
            print("Location:", item["path"])
            print("Extension:", item["extension"])
            print("Size:", item["size"], "bytes")
            print("SHA-256:", item["sha256"])

    # Clean scan message
    if not known_threats and not review_files:

        print(
            "No known hash matches or flagged extensions found."
        )

    print("\nScan Time:", datetime.now().strftime(
        "%Y-%m-%d %H:%M:%S"
    ))

    print("Files were not deleted, modified or executed.")

    print("=" * 55)


# ==================================================
# PROGRAM ENTRY POINT
# ==================================================

if __name__ == "__main__":

    if len(sys.argv) > 1:
        folder = sys.argv[1]
    else:
        folder = input("Enter folder path to scan: ")

    scan_folder(folder)
