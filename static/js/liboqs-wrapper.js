// Proper liboqs WebAssembly wrapper for client-side Kyber operations
class LibOQSWrapper {
    constructor() {
        this.isInitialized = false;
        this.wasmModule = null;
        this.primitives = null;
    }

    async initialize() {
        if (this.isInitialized) return true;

        try {
            // Load the WebAssembly module
            this.wasmModule = await CreateLibOQS();
            
            // Set up primitives
            this.primitives = {
                malloc: this.wasmModule.cwrap('malloc', 'number', ['number']),
                free: this.wasmModule.cwrap('free', 'void', ['number']),
                OQS_MEM_secure_free: this.wasmModule.cwrap('OQS_MEM_secure_free', 'void', ['number', 'number']),
                
                OQS_KEM_new: this.wasmModule.cwrap('OQS_KEM_new', 'number', ['string']),
                OQS_KEM_free: this.wasmModule.cwrap('OQS_KEM_free', 'void', ['number']),
                OQS_KEM_keypair: this.wasmModule.cwrap('OQS_KEM_keypair', 'number', ['number', 'number', 'number']),
                OQS_KEM_decaps: this.wasmModule.cwrap('OQS_KEM_decaps', 'number', ['number', 'number', 'number', 'number']),
                
                OQS_KEM_get_length_public_key: this.wasmModule.cwrap('OQS_KEM_get_length_public_key', 'number', ['number']),
                OQS_KEM_get_length_secret_key: this.wasmModule.cwrap('OQS_KEM_get_length_secret_key', 'number', ['number']),
                OQS_KEM_get_length_ciphertext: this.wasmModule.cwrap('OQS_KEM_get_length_ciphertext', 'number', ['number']),
                OQS_KEM_get_length_shared_secret: this.wasmModule.cwrap('OQS_KEM_get_length_shared_secret', 'number', ['number']),
                
                HEAPU8: this.wasmModule.HEAPU8
            };

            this.isInitialized = true;
            console.log('LibOQS WebAssembly initialized successfully');
            return true;
        } catch (error) {
            console.error('Failed to initialize LibOQS WebAssembly:', error);
            return false;
        }
    }

    // Decrypt message using stored private key and Kyber ciphertext
    async decryptMessage(encryptedData, kyberCiphertext, storedPrivateKey) {
        if (!this.isInitialized) {
            throw new Error('LibOQS not initialized');
        }

        const cleanupStack = [];
        try {
            console.log('Starting Kyber decapsulation...');
            
            // Create KEM instance
            const kem = this.primitives.OQS_KEM_new('ML-KEM-512');
            if (kem === 0) {
                throw new Error('Failed to create ML-KEM-512 instance');
            }
            cleanupStack.push(() => this.primitives.OQS_KEM_free(kem));

            // Get key lengths
            const secretKeyLen = this.primitives.OQS_KEM_get_length_secret_key(kem);
            const ciphertextLen = this.primitives.OQS_KEM_get_length_ciphertext(kem);
            const sharedSecretLen = this.primitives.OQS_KEM_get_length_shared_secret(kem);

            console.log('Key lengths:', { secretKeyLen, ciphertextLen, sharedSecretLen });

            // Allocate memory
            const secretKeyPtr = this.primitives.malloc(secretKeyLen);
            const ciphertextPtr = this.primitives.malloc(ciphertextLen);
            const sharedSecretPtr = this.primitives.malloc(sharedSecretLen);
            
            cleanupStack.push(() => this.primitives.OQS_MEM_secure_free(secretKeyPtr, secretKeyLen));
            cleanupStack.push(() => this.primitives.OQS_MEM_secure_free(ciphertextPtr, ciphertextLen));
            cleanupStack.push(() => this.primitives.OQS_MEM_secure_free(sharedSecretPtr, sharedSecretLen));

            // Copy stored private key to WebAssembly memory
            const privateKeyBytes = this.base64ToUint8Array(storedPrivateKey);
            if (privateKeyBytes.length !== secretKeyLen) {
                throw new Error(`Private key length mismatch: expected ${secretKeyLen}, got ${privateKeyBytes.length}`);
            }
            this.primitives.HEAPU8.set(privateKeyBytes, secretKeyPtr);

            // Copy ciphertext to WebAssembly memory
            const ciphertextBytes = this.base64ToUint8Array(kyberCiphertext);
            if (ciphertextBytes.length !== ciphertextLen) {
                throw new Error(`Ciphertext length mismatch: expected ${ciphertextLen}, got ${ciphertextBytes.length}`);
            }
            this.primitives.HEAPU8.set(ciphertextBytes, ciphertextPtr);

            // Perform decapsulation
            console.log('Performing decapsulation...');
            const status = this.primitives.OQS_KEM_decaps(kem, sharedSecretPtr, ciphertextPtr, secretKeyPtr);
            if (status !== 0) {
                throw new Error(`Decapsulation failed with status: ${status}`);
            }

            // Extract shared secret
            const sharedSecret = new Uint8Array(this.primitives.HEAPU8.buffer, sharedSecretPtr, sharedSecretLen).slice();
            console.log('Decapsulation successful, shared secret:', Array.from(sharedSecret.slice(0,8)).map(b => b.toString(16).padStart(2, '0')).join(''));

            // Decrypt with AES using Kyber shared secret for true E2E encryption
            return await this.decryptWithAES(encryptedData, sharedSecret);

        } catch (error) {
            console.error('Decryption error:', error);
            throw error;
        } finally {
            // Clean up memory
            cleanupStack.forEach(cleanup => cleanup());
        }
    }

    async decryptWithAES(encryptedData, sharedSecret) {
        try {
            console.log('AES decryption data:', {
                sharedSecretLen: sharedSecret.length,
                ciphertext: encryptedData.ciphertext?.substring(0, 20),
                nonce: encryptedData.nonce?.substring(0, 20),
                tag: encryptedData.tag?.substring(0, 20)
            });
            
            // Import shared secret as AES key
            const aesKey = await window.crypto.subtle.importKey(
                'raw',
                sharedSecret,
                { name: 'AES-GCM' },
                false,
                ['decrypt']
            );

            const { ciphertext, nonce, tag } = encryptedData;
            
            // Combine ciphertext and tag for AES-GCM
            const ciphertextBytes = this.base64ToUint8Array(ciphertext);
            const tagBytes = this.base64ToUint8Array(tag);
            console.log('Decoded lengths:', { ciphertext: ciphertextBytes.length, tag: tagBytes.length });
            
            const combined = new Uint8Array(ciphertextBytes.length + tagBytes.length);
            combined.set(ciphertextBytes, 0);
            combined.set(tagBytes, ciphertextBytes.length);

            // Decrypt
            const decrypted = await window.crypto.subtle.decrypt(
                {
                    name: 'AES-GCM',
                    iv: this.base64ToUint8Array(nonce)
                },
                aesKey,
                combined
            );

            return new TextDecoder().decode(decrypted);
        } catch (error) {
            console.error('AES decryption detailed error:', error);
            throw new Error(`AES decryption failed: ${error.message}`);
        }
    }

    base64ToUint8Array(base64) {
        const binaryString = atob(base64);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return bytes;
    }
}

// Global instance
window.libOQSWrapper = new LibOQSWrapper();