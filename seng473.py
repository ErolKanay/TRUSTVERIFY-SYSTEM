import hashlib
import json
import os
import argparse
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization

# --- BÖLÜM 1: HASHING VE YEREL BÜTÜNLÜK ---

def get_file_hash(filepath):
    """Bir dosyanın SHA-256 hash'ini üretir[cite: 8]."""
    sha256_hash = hashlib.sha256()
    with open(filepath, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def generate_manifest(directory):
    """Dizindeki dosyaları tarar ve metadata.json oluşturur."""
    manifest = {}
    for filename in os.listdir(directory):
        filepath = os.path.join(directory, filename)
        if os.path.isfile(filepath) and filename != "metadata.json" and not filename.endswith(".pem") and not filename.endswith(".sig"):
            manifest[filename] = get_file_hash(filepath)
    
    with open("metadata.json", "w") as f:
        json.dump(manifest, f, indent=4)
    print("[+] metadata.json oluşturuldu.")

def check_integrity():
    """Dosyaları metadata.json ile karşılaştırır[cite: 10]."""
    if not os.path.exists("metadata.json"):
        print("[!] Hata: metadata.json bulunamadı!")
        return

    with open("metadata.json", "r") as f:
        manifest = json.load(f)

    tampered = False
    for filename, original_hash in manifest.items():
        if not os.path.exists(filename):
            print(f"[!] KAyıp Dosya: {filename}")
            tampered = True
            continue
        
        current_hash = get_file_hash(filename)
        if current_hash != original_hash:
            print(f"[!] DEĞİŞTİRİLMİŞ (Tampered): {filename}")
            tampered = True
        else:
            print(f"[OK] Doğrulandı: {filename}")
    
    if not tampered:
        print("[SUCCESS] Tüm dosyalar sağlam.")

# --- BÖLÜM 2: DİJİTAL İMZALAR (RSA) ---

def generate_keys():
    """RSA Anahtar çifti üretir ve dosyalara kaydeder."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()

    # Özel Anahtarı Kaydet
    with open("private_key.pem", "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption()
        ))
    
    # Açık Anahtarı Kaydet
    with open("public_key.pem", "wb") as f:
        f.write(public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        ))
    print("[+] RSA Anahtar çifti üretildi (private_key.pem, public_key.pem).")

def sign_manifest():
    """metadata.json dosyasını özel anahtar ile imzalar."""
    if not os.path.exists("private_key.pem") or not os.path.exists("metadata.json"):
        print("[!] Hata: Anahtar veya metadata.json eksik!")
        return

    with open("private_key.pem", "rb") as key_file:
        private_key = serialization.load_pem_private_key(key_file.read(), password=None)

    with open("metadata.json", "rb") as f:
        manifest_data = f.read()

    signature = private_key.sign(
        manifest_data,
        padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
        hashes.SHA256()
    )

    with open("metadata.sig", "wb") as f:
        f.write(signature)
    print("[+] metadata.json imzalandı (metadata.sig).")

def verify_manifest():
    """İmzayı ve gönderenin açık anahtarını kullanarak doğrular."""
    if not all(os.path.exists(f) for f in ["public_key.pem", "metadata.json", "metadata.sig"]):
        print("[!] Hata: Doğrulama için gerekli dosyalar eksik!")
        return

    with open("public_key.pem", "rb") as key_file:
        public_key = serialization.load_pem_public_key(key_file.read())

    with open("metadata.json", "rb") as f:
        manifest_data = f.read()

    with open("metadata.sig", "rb") as f:
        signature = f.read()

    try:
        public_key.verify(
            signature,
            manifest_data,
            padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH),
            hashes.SHA256()
        )
        print("[VERIFIED] İmza geçerli! Manifest değiştirilmemiş ve gönderen doğru.")
        check_integrity() # İmza doğruysa dosya içeriklerini de kontrol et
    except Exception:
        print("[FAILED] Doğrulama Başarısız! İmza geçersiz veya manifest kurcalanmış.")

# --- CLI ARAYÜZÜ ---

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="TrustVerify CLI Tool")
    parser.add_argument("action", choices=["keygen", "init", "check", "sign", "verify"], help="Yapılacak işlem")
    args = parser.parse_args()

    if args.action == "keygen":
        generate_keys()
    elif args.action == "init":
        generate_manifest(".")
    elif args.action == "check":
        check_integrity()
    elif args.action == "sign":
        sign_manifest()
    elif args.action == "verify":
        verify_manifest()