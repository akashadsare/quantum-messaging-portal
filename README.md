# Quantum Messaging Portal

A quantum-resistant end-to-end encrypted messaging system using post-quantum cryptography (ML-KEM-512/Kyber) with client-side decryption via WebAssembly.

## Table of Contents
- [Overview](#overview)
- [Architecture](#architecture)
- [File Structure](#file-structure)
- [Process Flows](#process-flows)
- [Function Documentation](#function-documentation)
- [Deployment Guide](#deployment-guide)
- [liboqs Integration](#liboqs-integration)
- [Custom JavaScript Wrapper](#custom-javascript-wrapper)
- [Credits](#credits)

## Overview

This project implements the first practical browser-based post-quantum cryptography messaging system using:
- **ML-KEM-512** (Kyber) for quantum-resistant key exchange
- **AES-256-GCM** for message encryption
- **WebAssembly** for client-side cryptographic operations
- **End-to-end encryption** with zero server trust

## Architecture

### System Architecture
```
┌─────────────────┐    HTTPS/WSS    ┌──────────────┐    HTTPS/WSS    ┌─────────────────┐
│   Client A      │◄──────────────►│    Server    │◄──────────────►│   Client B      │
│                 │                 │              │                 │                 │
│ ┌─────────────┐ │                 │ ┌──────────┐ │                 │ ┌─────────────┐ │
│ │ liboqs WASM │ │                 │ │ Flask    │ │                 │ │ liboqs WASM │ │
│ │ ML-KEM-512  │ │                 │ │ SocketIO │ │                 │ │ ML-KEM-512  │ │
│ └─────────────┘ │                 │ └──────────┘ │                 │ └─────────────┘ │
│                 │                 │              │                 │                 │
│ Private Key     │                 │ Public Keys  │                 │ Private Key     │
│ (Never Shared)  │                 │ (Relay Only) │                 │ (Never Shared)  │
└─────────────────┘                 └──────────────┘                 └─────────────────┘
```

### Security Model
- **Client-Side Key Generation**: ML-KEM-512 keypairs generated in WebAssembly
- **Public Key Exchange**: Server relays public keys without storing private keys
- **Message Encryption**: Each message encrypted with unique AES key
- **Key Encapsulation**: AES keys protected with recipient's Kyber public key
- **Client-Side Decryption**: All decryption happens in WebAssembly sandbox

## File Structure

### Backend Files

#### `app.py` - Flask Application Server
**Purpose**: Main web server handling HTTP requests and WebSocket connections
**Functions**:
- `index()`: Serves landing page
- `conversation(room_id)`: Serves chat room interface
- `handle_join(data)`: Manages user joining rooms
- `handle_message(data)`: Processes and relays encrypted messages
- `handle_leave(data)`: Handles user disconnection

#### `crypto_service.py` - Server-Side Cryptography
**Purpose**: Provides cryptographic operations for message encryption
**Functions**:
- `generate_keypair()`: Creates ML-KEM-512 keypair using liboqs
- `encapsulate(public_key)`: Performs key encapsulation
- `encrypt_message(message, shared_secret)`: Encrypts with AES-256-GCM

### Frontend Files

#### `static/js/app.js` - Main Application Controller
**Purpose**: Orchestrates client-side application logic
**Functions**:
- `initializeApp()`: Sets up crypto and UI components
- `sendMessage()`: Handles complete message sending workflow
- `displayMessage(data)`: Renders messages in chat interface
- `showCryptoWarning()`: Displays fallback warnings for unsupported browsers
- `updateUserList(users)`: Updates online user display

#### `static/js/secure-crypto.js` - Crypto Coordinator
**Purpose**: Manages cryptographic operations and fallback mechanisms
**Functions**:
- `initialize()`: Sets up crypto environment with Web Crypto API fallbacks
- `generateKeyPair()`: Creates user keypairs for key exchange
- `encryptMessage(message, recipientPublicKey)`: Encrypts outgoing messages
- `decryptMessage(encryptedData)`: Coordinates message decryption
- `exportKey(key)`: Exports keys for transmission

#### `static/js/crypto-client.js` - WebSocket Communication
**Purpose**: Handles real-time communication with server
**Functions**:
- `connect(room, username)`: Establishes WebSocket connection
- `sendMessage(encryptedMessage)`: Transmits encrypted messages
- `handleIncomingMessage(data)`: Processes received encrypted messages
- `disconnect()`: Cleanly closes WebSocket connection

#### `static/js/liboqs-wrapper.js` - WebAssembly Interface
**Purpose**: Custom JavaScript interface to liboqs WebAssembly module
**Functions**:
- `decryptMessage(ciphertext, privateKey)`: Main decryption entry point
- `decryptWithAES(encryptedData, sharedSecret)`: AES decryption using derived key
- `_allocateMemory(size)`: WebAssembly memory allocation
- `_freeMemory(ptr)`: Proper memory cleanup
- `_callLiboqs(func, args)`: Safe C function invocation wrapper

#### `static/js/liboqs.js` & `static/js/liboqs.wasm` - WebAssembly Module
**Purpose**: Compiled liboqs library for browser execution
**Capabilities**:
- ML-KEM-512 key generation and operations
- Memory-safe cryptographic operations
- Quantum-resistant algorithms in browser sandbox

### Template Files

#### `templates/base.html` - Base Template
**Purpose**: Common HTML structure and script loading
**Features**:
- Loads JavaScript modules in dependency order
- Responsive Bootstrap layout
- Crypto library script inclusions

#### `templates/index.html` - Landing Page
**Purpose**: User entry point for joining conversations
**Features**:
- Room ID input and validation
- Username input
- Crypto support status indicators

#### `templates/conversation.html` - Chat Interface
**Purpose**: Main messaging interface
**Features**:
- Real-time message display with timestamps
- Message composition area
- Online user list
- Encryption status indicators
- Debug logging for development

## Process Flows

### User Registration Flow
1. User enters room ID and username
2. Client generates ML-KEM-512 keypair in WebAssembly
3. Public key sent to server for relay
4. User joins room with encrypted communication ready

### Message Encryption Flow
```
Client A                           Server                          Client B
--------                           ------                          --------
1. Compose message
2. Generate random AES key
3. Encrypt message with AES-256-GCM
4. Encapsulate AES key with B's Kyber public key
5. Send {kyber_ciphertext, aes_ciphertext, nonce} ──► Relay message ──► Receive bundle
                                                                        6. Decapsulate shared secret
                                                                        7. Decrypt AES ciphertext
                                                                        8. Display plaintext
```

### Message Decryption Flow
1. **Receive Encrypted Bundle**: Client receives {kyber_ciphertext, aes_ciphertext, nonce}
2. **WebAssembly Decapsulation**: liboqs-wrapper.js calls WASM to decapsulate shared secret
3. **AES Key Derivation**: Derive AES key from shared secret using HKDF
4. **Message Decryption**: Decrypt AES ciphertext using derived key
5. **Display Message**: Show plaintext in chat interface

## Function Documentation

### Core Cryptographic Functions

#### `crypto_service.generate_keypair()`
```python
def generate_keypair():
    """Generate ML-KEM-512 keypair using liboqs"""
    # Returns: (public_key_bytes, private_key_bytes)
```

#### `liboqs-wrapper.decryptMessage(ciphertext, privateKey)`
```javascript
async decryptMessage(ciphertext, privateKey) {
    // Decapsulates Kyber ciphertext and decrypts AES message
    // Returns: decrypted plaintext string
}
```

#### `secure-crypto.encryptMessage(message, recipientPublicKey)`
```javascript
async encryptMessage(message, recipientPublicKey) {
    // Encrypts message with AES and encapsulates key with Kyber
    // Returns: {kyber_ciphertext, aes_ciphertext, nonce}
}
```

### Communication Functions

#### `handle_message(data)` - Server
```python
def handle_message(data):
    """Process and relay encrypted messages between clients"""
    # Validates message format and broadcasts to room
```

#### `crypto-client.sendMessage(encryptedMessage)`
```javascript
sendMessage(encryptedMessage) {
    // Transmits encrypted message via WebSocket
    // Handles connection errors and retries
}
```

## Deployment Guide

### Prerequisites
- Python 3.8+
- pip (Python package manager)
- Modern web browser with WebAssembly support

### Installation Steps

1. **Clone Repository**
```bash
git clone <repository-url>
cd quantum-messaging-portal
```

2. **Install Python Dependencies**
```bash
pip install -r requirements.txt
```

3. **Verify WebAssembly Files**
Ensure these files exist:
- `static/js/liboqs.js`
- `static/js/liboqs.wasm`

4. **Run Application**
```bash
python app.py
```

5. **Access Application**
Open browser to: `https://localhost:5000`

### Production Deployment

#### Environment Variables
```bash
export FLASK_ENV=production
export SECRET_KEY=your-secret-key-here
```

#### HTTPS Configuration
- Replace `ssl_context='adhoc'` with proper SSL certificates
- Configure reverse proxy (nginx/Apache) for production

#### Security Considerations
- Use proper SSL certificates (not self-signed)
- Configure CORS policies
- Implement rate limiting
- Add input validation and sanitization

### Browser Compatibility
- **Supported**: Chrome 57+, Firefox 52+, Safari 11+, Edge 16+
- **Required Features**: WebAssembly, Web Crypto API, WebSocket
- **HTTPS Required**: Web Crypto API only works in secure contexts

## liboqs Integration

### About liboqs
[liboqs](https://github.com/open-quantum-safe/liboqs) is an open-source C library for quantum-resistant cryptographic algorithms, developed by the Open Quantum Safe project.

**Original Authors**: Open Quantum Safe Project
**License**: MIT License
**Repository**: https://github.com/open-quantum-safe/liboqs

### WebAssembly Compilation
The liboqs library was compiled to WebAssembly using Emscripten:

```bash
# Build process (simplified)
emcc -O3 -s WASM=1 -s EXPORTED_FUNCTIONS='["_malloc","_free"]' \
     -s EXPORTED_RUNTIME_METHODS='["ccall","cwrap","HEAPU8"]' \
     liboqs_sources -o liboqs.js
```

### Integration Challenges
- **Memory Management**: Manual malloc/free required in WebAssembly
- **Function Binding**: C functions needed JavaScript wrappers
- **Data Marshalling**: Converting between JavaScript and C data types
- **Error Handling**: Translating C return codes to JavaScript exceptions

## Custom JavaScript Wrapper

### Why Custom Wrapper Was Needed
The liboqs WebAssembly build provides only raw C function exports without JavaScript convenience methods. A custom wrapper was essential for:

- **Memory Safety**: Proper allocation/deallocation patterns
- **Error Handling**: Converting C return codes to JavaScript exceptions
- **API Usability**: High-level functions for common operations
- **Data Conversion**: Handling ArrayBuffer ↔ WASM memory conversion

### Implementation Process

#### 1. Analysis Phase
- Examined liboqs.js exports: `ccall`, `cwrap`, `HEAPU8`
- Identified required C functions for ML-KEM-512 operations
- Studied liboqs C API documentation

#### 2. Memory Management Pattern
```javascript
_allocateMemory(size) {
    const ptr = this.Module._malloc(size);
    if (!ptr) throw new Error('Memory allocation failed');
    return ptr;
}

_freeMemory(ptr) {
    if (ptr) this.Module._free(ptr);
}
```

#### 3. Function Binding
```javascript
// Bind C functions to JavaScript
const kemDecrypt = Module.cwrap('OQS_KEM_decaps', 'number', 
    ['number', 'number', 'number', 'number']);
```

#### 4. High-Level API Design
Created intuitive JavaScript methods wrapping complex C operations:
- `decryptMessage()`: Complete decryption workflow
- `decryptWithAES()`: AES decryption helper
- Error handling with try-catch blocks
- Async patterns for UI responsiveness

#### 5. Testing and Validation
- Iterative testing with actual Kyber ciphertexts
- Memory leak detection and prevention
- Cross-browser compatibility testing
- Performance optimization

### Wrapper Architecture
```javascript
class LibOQSWrapper {
    constructor(wasmModule) {
        this.Module = wasmModule;
        this.initialized = false;
    }

    async decryptMessage(ciphertext, privateKey) {
        // Main entry point for message decryption
        // Handles Kyber decapsulation + AES decryption
    }

    async decryptWithAES(encryptedData, sharedSecret) {
        // AES-256-GCM decryption using derived key
    }

    _allocateMemory(size) {
        // Safe memory allocation with error handling
    }

    _freeMemory(ptr) {
        // Proper memory cleanup
    }
}
```

This custom wrapper enables seamless integration between JavaScript application code and the liboqs WebAssembly module, providing the missing bridge for post-quantum cryptography in browsers.

## Credits

### liboqs Library
- **Project**: Open Quantum Safe - liboqs
- **Authors**: Open Quantum Safe Project contributors
- **Repository**: https://github.com/open-quantum-safe/liboqs
- **License**: MIT License
- **Description**: C library for quantum-resistant cryptographic algorithms

### ML-KEM (Kyber) Algorithm
- **Standardized by**: NIST (National Institute of Standards and Technology)
- **Standard**: FIPS 203 - Module-Lattice-Based Key-Encapsulation Mechanism
- **Original Paper**: "CRYSTALS-Kyber: a CCA-secure module-lattice-based KEM"

### Dependencies
- **Flask**: Web framework for Python
- **Flask-SocketIO**: WebSocket support for real-time communication
- **Bootstrap**: Frontend CSS framework
- **Emscripten**: WebAssembly compilation toolchain

### Development
This quantum messaging portal was developed as an innovative implementation of post-quantum cryptography in web browsers, creating the first practical JavaScript interface for liboqs WebAssembly operations.

## License

This project builds upon the MIT-licensed liboqs library and is distributed under the same license terms. See individual component licenses for specific terms.

## Security Notice

This implementation is for educational and research purposes. While using standardized post-quantum algorithms, a full security audit is recommended before production use in security-critical applications.