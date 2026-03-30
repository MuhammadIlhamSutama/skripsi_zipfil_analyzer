scanner.py  venv  virus.txt
root@chimera-VirtualBox:/opt/archive_scanner# cat scanner.py 
import os
import time
import json
import hashlib
import zipfile
import tarfile
import rarfile
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

# ==========================================
# KONFIGURASI
# ==========================================
# Tambahkan folder-folder penting di sini
WATCH_DIRECTORIES = [
    os.path.expanduser("~/Downloads"),
    "/tmp",
    "/home",
    "/var/www/html"
]

LOG_FILE = "/var/log/archive_scanner.log"
CHUNK_SIZE = 8192
ALLOWED_EXTENSIONS = ('.zip', '.rar', '.tar', '.gz', '.tgz')

# ==========================================
# FUNGSI UTILITAS
# ==========================================
def write_json_log(data):
    """Menulis hasil analisis ke log dalam format JSON untuk Wazuh."""
    try:
        with open(LOG_FILE, "a") as f:
            f.write(json.dumps(data) + "\n")
    except Exception as e:
        print(f"Gagal menulis log: {e}")

def hash_and_detect(fileobj, filename, archive_name, full_path):
    """Membaca stream file, menghitung SHA256, dan deteksi PE Header."""
    sha256 = hashlib.sha256()
    try:
        # Baca 2 byte pertama untuk deteksi PE (Magic Byte 'MZ')
        header = fileobj.read(2)
        sha256.update(header)
        
        # Lanjutkan hashing sisa file
        while chunk := fileobj.read(CHUNK_SIZE):
            sha256.update(chunk)
        
        is_pe = (header == b"MZ")
        
        log_entry = {
            "timestamp": time.strftime('%Y-%m-%dT%H:%M:%S%z'),
            "integration": "archive_analyzer",
            "archive_path": full_path,
            "archive_name": archive_name,
            "file_inside": filename,
            "sha256": sha256.hexdigest(),
            "is_pe_executable": is_pe
        }
        write_json_log(log_entry)
        
    except Exception as e:
        write_json_log({"error": f"Error stream {filename}: {str(e)}", "archive": archive_name})

# ==========================================
# EVENT HANDLER (WATCHDOG)
# ==========================================
class ArchiveHandler(FileSystemEventHandler):
    def on_created(self, event):
        if event.is_directory:
            return
        
        file_path = event.src_path
        if not file_path.lower().endswith(ALLOWED_EXTENSIONS):
            return

        print(f"[*] Menganalisis file baru: {file_path}")
        time.sleep(1)  # Beri jeda singkat agar file selesai tersalin sempurna ke disk

        try:
            # --- ZIP HANDLER ---
            if file_path.lower().endswith(".zip"):
                with zipfile.ZipFile(file_path, 'r') as z:
                    filenames = z.namelist()

                    def process_zip_contents(zip_obj):
                        for info in zip_obj.infolist():
                            if not info.is_dir():
                                with zip_obj.open(info) as f:
                                    hash_and_detect(f, info.filename, os.path.basename(file_path), file_path)

                    try:
                        process_zip_contents(z)
                    except RuntimeError as e:
                        if 'encrypted' in str(e) or 'password' in str(e):
                            
                            try:
                                z.setpassword(b"infected")
                                process_zip_contents(z)
                                print(f"[+] Berhasil membuka ZIP terproteksi: {file_path}")
                            except Exception as pass_err:
                                write_json_log({"error": f"Password salah atau ZIP korup: {str(pass_err)}", "path": file_path})
                        else:
                            raise e
            # --- RAR HANDLER ---
            elif file_path.lower().endswith(".rar"):
                with rarfile.RarFile(file_path) as r:
                    for info in r.infolist():
                        if not info.is_dir():
                            with r.open(info) as f:
                                hash_and_detect(f, info.filename, os.path.basename(file_path), file_path)

            # --- TAR HANDLER ---
            elif file_path.lower().endswith((".tar", ".gz", ".tgz")):
                mode = 'r:*'
                with tarfile.open(file_path, mode) as tar:
                    for member in tar.getmembers():
                        if member.isfile():
                            f = tar.extractfile(member)
                            if f:
                                hash_and_detect(f, member.name, os.path.basename(file_path), file_path)

        except Exception as e:
            write_json_log({"error": f"Gagal memproses archive: {str(e)}", "path": file_path})

# ==========================================
# MAIN RUNNER
# ==========================================
if __name__ == "__main__":
    # Pastikan file log tersedia
    if not os.path.exists(LOG_FILE):
        with open(LOG_FILE, 'a') as f: pass
    
    event_handler = ArchiveHandler()
    observer = Observer()

    for path in WATCH_DIRECTORIES:
        if os.path.exists(path):
            observer.schedule(event_handler, path, recursive=True)
            print(f"[+] Monitoring aktif pada: {path}")
        else:
            print(f"[!] Folder tidak ditemukan: {path}")

    observer.start()
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        observer.stop()
    observer.join()
