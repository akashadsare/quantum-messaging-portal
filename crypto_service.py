import oqs
import base64
import os
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend

class CryptoService:
    def __init__(self):
        self.kem_algorithm = "ML-KEM-512"
    
    def generate_keypair(self):
        """Generate Kyber512 key pair"""
        try:
            with oqs.KeyEncapsulation(self.kem_algorithm) as client:
                public_key = client.generate_keypair()
                private_key = client.export_secret_key()
                return {
                    'public_key': base64.b64encode(public_key).decode('utf-8'),
                    'private_key': base64.b64encode(private_key).decode('utf-8')
                }
        except Exception as e:
            raise ValueError(f"Keypair generation failed: {str(e)}")
    
    def encapsulate_secret(self, public_key_b64):
        """Encapsulate a shared secret using recipient's public key"""
        try:
            public_key = base64.b64decode(public_key_b64.encode('utf-8'))
            with oqs.KeyEncapsulation(self.kem_algorithm) as client:
                ciphertext, shared_secret = client.encap_secret(public_key)
                return {
                    'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
                    'shared_secret': shared_secret
                }
        except Exception as e:
            raise ValueError(f"Key encapsulation failed: {str(e)}")
    
    def decapsulate_secret(self, private_key_b64, ciphertext_b64):
        """Decapsulate shared secret using private key"""
        try:
            private_key = base64.b64decode(private_key_b64.encode('utf-8'))
            ciphertext = base64.b64decode(ciphertext_b64.encode('utf-8'))
            with oqs.KeyEncapsulation(self.kem_algorithm, private_key) as client:
                shared_secret = client.decap_secret(ciphertext)
                return shared_secret
        except Exception as e:
            raise ValueError(f"Key decapsulation failed: {str(e)}")
    
    def encrypt_message(self, message, shared_secret):
        """Encrypt message using AES-256-GCM with Kyber512 shared secret"""
        try:
            # Ensure we have exactly 32 bytes for AES-256
            if len(shared_secret) != 32:
                raise ValueError(f"Shared secret must be exactly 32 bytes, got {len(shared_secret)}")
            aes_key = shared_secret[:32]  # AES-256 requires 32-byte key
            nonce = os.urandom(12)  # 96-bit nonce for GCM
            
            cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce), backend=default_backend())
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(message.encode('utf-8')) + encryptor.finalize()
            
            return {
                'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'tag': base64.b64encode(encryptor.tag).decode('utf-8')
            }
        except Exception as e:
            raise ValueError(f"Encryption failed: {str(e)}")
    
    def decrypt_message(self, ciphertext_b64, nonce_b64, tag_b64, shared_secret):
        """Decrypt message using AES-GCM with shared secret"""
        try:
            if len(shared_secret) != 32:
                raise ValueError(f"Shared secret must be exactly 32 bytes, got {len(shared_secret)}")
                
            aes_key = shared_secret[:32]
            ciphertext = base64.b64decode(ciphertext_b64.encode('utf-8'))
            nonce = base64.b64decode(nonce_b64.encode('utf-8'))
            tag = base64.b64decode(tag_b64.encode('utf-8'))
            
            cipher = Cipher(algorithms.AES(aes_key), modes.GCM(nonce, tag), backend=default_backend())
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            return plaintext.decode('utf-8')
        except (ValueError, TypeError, UnicodeDecodeError) as e:
            raise ValueError(f"Decryption failed: {str(e)}")