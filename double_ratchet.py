import os
import base64
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
import json

class DoubleRatchet:
    def __init__(self, crypto_service):
        self.crypto_service = crypto_service
        self.backend = default_backend()
        
    def generate_ephemeral_keypair(self):
        """Generate X25519 ephemeral key pair for DH ratchet"""
        private_key = x25519.X25519PrivateKey.generate()
        public_key = private_key.public_key()
        
        return {
            'private_key': private_key.private_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PrivateFormat.Raw,
                encryption_algorithm=serialization.NoEncryption()
            ),
            'public_key': public_key.public_bytes(
                encoding=serialization.Encoding.Raw,
                format=serialization.PublicFormat.Raw
            )
        }
    
    def derive_keys(self, shared_secret, salt=None):
        """Derive encryption and MAC keys from shared secret using HKDF"""
        if salt is None:
            salt = os.urandom(32)
            
        hkdf = HKDF(
            algorithm=hashes.SHA256(),
            length=64,  # 32 bytes for encryption + 32 bytes for MAC
            salt=salt,
            info=b'double_ratchet_keys',
            backend=self.backend
        )
        
        derived = hkdf.derive(shared_secret)
        return {
            'encryption_key': derived[:32],
            'mac_key': derived[32:]
        }
    
    def encrypt_with_forward_secrecy(self, message, recipient_public_key, sender_ratchet_state=None):
        """Encrypt message with forward secrecy using Double Ratchet"""
        try:
            # Generate ephemeral keypair for this message
            ephemeral_keypair = self.generate_ephemeral_keypair()
            
            # Perform DH with recipient's public key
            ephemeral_private = x25519.X25519PrivateKey.from_private_bytes(ephemeral_keypair['private_key'])
            recipient_public = x25519.X25519PublicKey.from_public_bytes(
                base64.b64decode(recipient_public_key.encode('utf-8'))
            )
            
            # Generate shared secret from DH
            dh_shared = ephemeral_private.exchange(recipient_public)
            
            # Derive encryption keys
            keys = self.derive_keys(dh_shared)
            
            # Encrypt message with AES-256-GCM
            nonce = os.urandom(12)
            cipher = Cipher(algorithms.AES(keys['encryption_key']), modes.GCM(nonce), backend=self.backend)
            encryptor = cipher.encryptor()
            ciphertext = encryptor.update(message.encode('utf-8')) + encryptor.finalize()
            
            return {
                'ciphertext': base64.b64encode(ciphertext).decode('utf-8'),
                'nonce': base64.b64encode(nonce).decode('utf-8'),
                'tag': base64.b64encode(encryptor.tag).decode('utf-8'),
                'ephemeral_public_key': base64.b64encode(ephemeral_keypair['public_key']).decode('utf-8'),
                'message_number': sender_ratchet_state.get('send_count', 0) if sender_ratchet_state else 0
            }
            
        except Exception as e:
            raise ValueError(f"Forward secrecy encryption failed: {str(e)}")
    
    def decrypt_with_forward_secrecy(self, encrypted_data, recipient_private_key):
        """Decrypt message with forward secrecy"""
        try:
            # Extract components
            ciphertext = base64.b64decode(encrypted_data['ciphertext'])
            nonce = base64.b64decode(encrypted_data['nonce'])
            tag = base64.b64decode(encrypted_data['tag'])
            ephemeral_public_key = base64.b64decode(encrypted_data['ephemeral_public_key'])
            
            # Perform DH with ephemeral public key
            recipient_private = x25519.X25519PrivateKey.from_private_bytes(
                base64.b64decode(recipient_private_key)
            )
            ephemeral_public = x25519.X25519PublicKey.from_public_bytes(ephemeral_public_key)
            
            # Generate shared secret
            dh_shared = recipient_private.exchange(ephemeral_public)
            
            # Derive decryption keys
            keys = self.derive_keys(dh_shared)
            
            # Decrypt message
            cipher = Cipher(algorithms.AES(keys['encryption_key']), modes.GCM(nonce, tag), backend=self.backend)
            decryptor = cipher.decryptor()
            plaintext = decryptor.update(ciphertext) + decryptor.finalize()
            
            return plaintext.decode('utf-8')
            
        except Exception as e:
            raise ValueError(f"Forward secrecy decryption failed: {str(e)}")

class RatchetState:
    """Manages ratchet state for a conversation"""
    def __init__(self, user_id, conversation_id):
        self.user_id = user_id
        self.conversation_id = conversation_id
        self.send_count = 0
        self.receive_count = 0
        self.root_key = None
        self.send_chain_key = None
        self.receive_chain_key = None
        self.dh_keypair = None
        self.remote_dh_public = None
        
    def advance_send_chain(self):
        """Advance the sending chain for forward secrecy"""
        self.send_count += 1
        if self.send_chain_key:
            # Derive new chain key (simplified)
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b'chain_key_salt',
                info=b'send_chain',
                backend=default_backend()
            )
            self.send_chain_key = hkdf.derive(self.send_chain_key)
    
    def advance_receive_chain(self):
        """Advance the receiving chain"""
        self.receive_count += 1
        if self.receive_chain_key:
            hkdf = HKDF(
                algorithm=hashes.SHA256(),
                length=32,
                salt=b'chain_key_salt',
                info=b'receive_chain',
                backend=default_backend()
            )
            self.receive_chain_key = hkdf.derive(self.receive_chain_key)
    
    def to_dict(self):
        """Serialize state for storage"""
        return {
            'user_id': self.user_id,
            'conversation_id': self.conversation_id,
            'send_count': self.send_count,
            'receive_count': self.receive_count,
            'root_key': base64.b64encode(self.root_key).decode('utf-8') if self.root_key else None,
            'send_chain_key': base64.b64encode(self.send_chain_key).decode('utf-8') if self.send_chain_key else None,
            'receive_chain_key': base64.b64encode(self.receive_chain_key).decode('utf-8') if self.receive_chain_key else None
        }
    
    @classmethod
    def from_dict(cls, data):
        """Deserialize state from storage"""
        state = cls(data['user_id'], data['conversation_id'])
        state.send_count = data.get('send_count', 0)
        state.receive_count = data.get('receive_count', 0)
        state.root_key = base64.b64decode(data['root_key'].encode('utf-8')) if data.get('root_key') else None
        state.send_chain_key = base64.b64decode(data['send_chain_key'].encode('utf-8')) if data.get('send_chain_key') else None
        state.receive_chain_key = base64.b64decode(data['receive_chain_key'].encode('utf-8')) if data.get('receive_chain_key') else None
        return state