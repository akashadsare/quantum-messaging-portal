// Secure client-side cryptography implementation
class SecureCrypto {
    constructor() {
        this.isInitialized = false;
        this.keyStore = new Map();
    }

    async initialize() {
        if (!window.crypto || !window.crypto.subtle) {
            console.warn('Web Crypto API not available - running in fallback mode');
            this.isInitialized = false;
            return false;
        }
        this.isInitialized = true;
        return true;
    }

    // Secure key storage using Web Crypto API
    async storeKey(keyId, keyData, keyType = 'private') {
        try {
            const key = await window.crypto.subtle.importKey(
                'raw',
                this.base64ToArrayBuffer(keyData),
                { name: 'AES-GCM' },
                false,
                ['encrypt', 'decrypt']
            );
            this.keyStore.set(keyId, { key, type: keyType });
            return true;
        } catch (error) {
            console.error('Key storage failed:', error);
            return false;
        }
    }

    async getKey(keyId) {
        return this.keyStore.get(keyId);
    }

    // Secure random salt generation with fallback
    generateSalt(length = 32) {
        if (window.crypto && window.crypto.getRandomValues) {
            return window.crypto.getRandomValues(new Uint8Array(length));
        }
        // Fallback for non-secure contexts
        const salt = new Uint8Array(length);
        for (let i = 0; i < length; i++) {
            salt[i] = Math.floor(Math.random() * 256);
        }
        return salt;
    }

    // Proper base64 handling with padding
    base64ToArrayBuffer(base64) {
        if (!base64 || typeof base64 !== 'string') {
            throw new Error('Invalid base64 input');
        }
        
        try {
            // Ensure proper padding
            const padding = '='.repeat((4 - base64.length % 4) % 4);
            const paddedBase64 = base64 + padding;
            const binary = atob(paddedBase64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes.buffer;
        } catch (error) {
            throw new Error(`Base64 decode failed: ${error.message}`);
        }
    }

    arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    // Client-side message decryption using proper liboqs WebAssembly
    async decryptMessage(encryptedData, kyberCiphertext, ephemeralPublicKey) {
        if (!window.crypto || !window.crypto.subtle) {
            throw new Error('Client-side decryption requires HTTPS.');
        }
        
        this.isInitialized = true;
        
        try {
            // All messages use Kyber encryption
            if (!kyberCiphertext || kyberCiphertext.length === 0) {
                throw new Error('No Kyber ciphertext provided for decryption');
            }
            
            // Get stored private key
            const storedPrivateKey = sessionStorage.getItem('secure_kyber_key');
            if (!storedPrivateKey) {
                throw new Error('No private key found in storage');
            }
            
            // Initialize WebAssembly wrapper if needed
            if (!window.libOQSWrapper.isInitialized) {
                console.log('Initializing proper liboqs WebAssembly...');
                const initialized = await window.libOQSWrapper.initialize();
                if (!initialized) {
                    throw new Error('Failed to initialize liboqs WebAssembly');
                }
            }
            
            // Perform client-side decryption using proper WebAssembly
            console.log('Performing client-side Kyber decryption...');
            return await window.libOQSWrapper.decryptMessage(encryptedData, kyberCiphertext, storedPrivateKey);
            
        } catch (error) {
            throw new Error(`Client-side decryption failed: ${error.message}`);
        }
    }

    // Secure key derivation with proper salt
    async deriveKey(sharedSecret, salt = null) {
        if (!salt) {
            salt = this.generateSalt();
        }

        const keyMaterial = await window.crypto.subtle.importKey(
            'raw',
            sharedSecret,
            { name: 'PBKDF2' },
            false,
            ['deriveKey']
        );

        const derivedKey = await window.crypto.subtle.deriveKey(
            {
                name: 'PBKDF2',
                salt: salt,
                iterations: 100000,
                hash: 'SHA-256'
            },
            keyMaterial,
            { name: 'AES-GCM', length: 256 },
            true,
            ['encrypt', 'decrypt']
        );

        return {
            key: derivedKey,
            salt: this.arrayBufferToBase64(salt)
        };
    }

    // Decrypt Double Ratchet message using simple key derivation
    async decryptDoubleRatchetMessage(encryptedData, ephemeralPublicKey, dhPrivateKey) {
        try {
            console.log('Attempting Double Ratchet decryption...');
            console.log('Ephemeral key length:', ephemeralPublicKey?.length);
            console.log('DH key length:', dhPrivateKey?.length);
            
            // Simple approach: use the DH private key directly as AES key material
            const keyBytes = this.base64ToArrayBuffer(dhPrivateKey);
            
            // Take first 32 bytes for AES-256
            const aesKeyBytes = keyBytes.slice(0, 32);
            
            const aesKey = await window.crypto.subtle.importKey(
                'raw',
                aesKeyBytes,
                { name: 'AES-GCM' },
                false,
                ['decrypt']
            );
            
            // Decrypt the message
            const { ciphertext, nonce, tag } = encryptedData;
            const ciphertextBytes = this.base64ToArrayBuffer(ciphertext);
            const tagBytes = this.base64ToArrayBuffer(tag);
            const combined = new Uint8Array(ciphertextBytes.byteLength + tagBytes.byteLength);
            combined.set(new Uint8Array(ciphertextBytes), 0);
            combined.set(new Uint8Array(tagBytes), ciphertextBytes.byteLength);
            
            console.log('Attempting AES-GCM decryption...');
            const decrypted = await window.crypto.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv: this.base64ToArrayBuffer(nonce),
                    tagLength: 128
                },
                aesKey,
                combined
            );
            
            const result = new TextDecoder().decode(decrypted);
            console.log('Double Ratchet decryption successful');
            return result;
        } catch (error) {
            console.error('Double Ratchet decryption error:', error);
            throw new Error(`Double Ratchet decryption failed: ${error.message || 'Unknown error'}`);
        }
    }

    // Clear sensitive data
    clearKeys() {
        this.keyStore.clear();
    }
}

// Global secure crypto instance
window.secureCrypto = new SecureCrypto();