// Client-side crypto operations - fallback to server-side decryption
class ClientCrypto {
    constructor() {
        this.isInitialized = false;
    }

    async initialize() {
        console.log("Initializing client-side crypto fallback...");
        this.isInitialized = true;
        return true;
    }



    // Client-side decryption using WebAssembly liboqs or Double Ratchet
    async decryptMessageClientSide(encryptedData, kyberCiphertext, ephemeralPublicKey) {
        return await window.secureCrypto.decryptMessage(encryptedData, kyberCiphertext, ephemeralPublicKey);
    }

    base64ToArrayBuffer(base64) {
        if (!base64 || typeof base64 !== 'string') {
            throw new Error('Invalid base64 input: ' + base64);
        }
        
        try {
            // Preserve padding characters for proper base64 decoding
            const cleanBase64 = base64.replace(/[^A-Za-z0-9+/=]/g, '');
            const binary = atob(cleanBase64);
            const bytes = new Uint8Array(binary.length);
            for (let i = 0; i < binary.length; i++) {
                bytes[i] = binary.charCodeAt(i);
            }
            return bytes.buffer;
        } catch (error) {
            console.error('Invalid base64 string:', base64);
            throw new Error('Invalid base64 encoding: ' + error.message);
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
}

// Global instance
const clientCrypto = new ClientCrypto();

// Client-side decryption with server-side fallback
window.decryptMessage = async function(messageId) {
    const myPrivateKey = sessionStorage.getItem('secure_kyber_key');
    
    if (!myPrivateKey) {
        throw new Error("No private key found. Keys are stored securely.");
    }

    if (!clientCrypto.isInitialized) {
        await clientCrypto.initialize();
    }

    // Client-side decryption only
    if (!window.secureCrypto.isInitialized) {
        throw new Error('Web Crypto API not available. Please use HTTPS or localhost.');
    }
    
    try {
        console.log(`Attempting client-side decryption for message ${messageId}`);
        
        const messageDataResponse = await fetch(`/get_message_data/${messageId}`);
        if (!messageDataResponse.ok) {
            throw new Error('Failed to fetch message data');
        }
        
        const messageData = await messageDataResponse.json();
        
        const encryptedData = {
            ciphertext: messageData.ciphertext,
            nonce: messageData.nonce,
            tag: messageData.tag
        };
        
        // Client-side Kyber decryption only
        const plaintext = await clientCrypto.decryptMessageClientSide(
            encryptedData, 
            messageData.kyber_ciphertext,
            messageData.ephemeral_public_key
        );
        
        console.log(`Successfully decrypted message ${messageId} client-side`);
        return plaintext;
    } catch (error) {
        console.error('Client-side decryption failed:', error);
        throw new Error(`Client-side decryption failed: ${error.message}`);
    }
};

// Secure key validation function
window.validatePrivateKey = async function() {
    const myPrivateKey = sessionStorage.getItem('secure_kyber_key');
    
    if (!myPrivateKey) {
        throw new Error("No private key found in secure storage.");
    }

    if (!clientCrypto.isInitialized) {
        await clientCrypto.initialize();
    }

    // Client-side validation only
    try {
        await window.secureCrypto.storeKey('test', myPrivateKey);
        return { status: 'success', message: 'Key validation passed' };
    } catch (error) {
        return { status: 'error', message: error.message };
    }
};

// Ensure function is available and initialize on DOM ready
document.addEventListener('DOMContentLoaded', async function() {
    try {
        await clientCrypto.initialize();
        console.log('Client crypto initialized on DOM ready');
        
        // Check if we have private keys in secure storage
        const myPrivateKey = sessionStorage.getItem('secure_kyber_key');
        const myDhPrivateKey = sessionStorage.getItem('secure_dh_key');
        
        if (myPrivateKey) {
            console.log('Kyber private key found in storage');
        }
        
        if (myDhPrivateKey) {
            console.log('Double Ratchet private key found in storage');
        }
    } catch (error) {
        console.error('Failed to initialize crypto on DOM ready:', error);
    }
});

console.log('decryptMessage function loaded:', typeof window.decryptMessage);
console.log('validatePrivateKey function loaded:', typeof window.validatePrivateKey);
console.log('Double Ratchet support enabled');