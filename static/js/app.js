// Secure quantum-resistant messaging client
let myPrivateKey = null;
let myDhPrivateKey = null;

document.addEventListener('DOMContentLoaded', async () => {
    try {
        const initialized = await window.secureCrypto.initialize();
        if (initialized) {
            console.log("Secure crypto initialized");
        } else {
            console.warn("Crypto running in fallback mode");
            showCryptoWarning();
        }
    } catch (error) {
        console.error("Failed to initialize crypto:", error);
        showCryptoError();
    }
    
    // Check for keys in secure storage
    try {
        myPrivateKey = sessionStorage.getItem('secure_kyber_key');
        myDhPrivateKey = sessionStorage.getItem('secure_dh_key');
    } catch (error) {
        console.warn('Secure storage access failed');
    }
    
    if (!myPrivateKey) {
        showNoKeyWarning();
    }
});

function showNoKeyWarning() {
    const warningDiv = document.createElement('div');
    warningDiv.className = 'alert alert-warning alert-dismissible fade show';
    warningDiv.innerHTML = `
        <strong>No Private Key Found:</strong> You need your private key to decrypt messages.
        Keys are stored securely and not exposed in URLs or logs.
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(warningDiv, container.firstChild);
    }
}

function showCryptoError() {
    const errorDiv = document.createElement('div');
    errorDiv.className = 'alert alert-danger';
    errorDiv.innerHTML = '<strong>Crypto Error:</strong> Web Crypto API not available. Use HTTPS.';
    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(errorDiv, container.firstChild);
    }
}

function showCryptoWarning() {
    const warningDiv = document.createElement('div');
    warningDiv.className = 'alert alert-warning';
    warningDiv.innerHTML = '<strong>Notice:</strong> Running in fallback mode. For enhanced security, use HTTPS.';
    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(warningDiv, container.firstChild);
    }
}

function showError(message) {
    const errorDiv = document.createElement('div');
    errorDiv.className = 'alert alert-danger alert-dismissible fade show';
    errorDiv.innerHTML = `
        <strong>Error:</strong> ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(errorDiv, container.firstChild);
    }
}

function showSuccess(message) {
    const successDiv = document.createElement('div');
    successDiv.className = 'alert alert-success alert-dismissible fade show';
    successDiv.innerHTML = `
        <strong>Success:</strong> ${message}
        <button type="button" class="btn-close" data-bs-dismiss="alert"></button>
    `;
    const container = document.querySelector('.container');
    if (container) {
        container.insertBefore(successDiv, container.firstChild);
    }
}

// Add key management button to navbar
function addKeyManagementButton() {
    const navbar = document.querySelector('.navbar-nav');
    if (navbar && document.querySelector('.nav-link[href="/logout"]')) {
        const keyButton = document.createElement('li');
        keyButton.className = 'nav-item';
        keyButton.innerHTML = '<a class="nav-link" href="#" onclick="generateKeyPair()"><i class="fas fa-key me-1"></i>Generate New Keys</a>';
        navbar.insertBefore(keyButton, navbar.lastElementChild);
    }
}

// Call this when DOM is loaded
document.addEventListener('DOMContentLoaded', addKeyManagementButton);

// Function to manually generate new keypair (for existing users)
async function generateKeyPair() {
    const confirmed = window.confirm("This will generate new keys and invalidate your old private key. Continue?");
    if (!confirmed) return;
    
    try {
        const response = await fetch('/generate_keypair', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' }
        });

        if (response.ok) {
            showSuccess("New keys generated! Redirecting to download page.");
            window.location.href = '/key_download';
        } else {
            const errorData = await response.json().catch(() => ({}));
            showError(`Failed to generate keys: ${errorData.error || 'Unknown error'}`);
        }
    } catch (error) {
        console.error("Error generating Kyber key pair:", error);
        showError("Network error generating keys");
    }
}

// Function to encrypt and send message
async function encryptAndSend(event) {
    event.preventDefault();

    if (!myPrivateKey) {
        showError("No private key found. Please generate keys first.");
        return;
    }

    const recipientId = document.getElementById('recipient').value;
    const messageText = document.getElementById('message').value;

    if (!recipientId || !messageText) {
        showError("Please select a recipient and type a message.");
        return;
    }

    try {
        const response = await fetch('/send', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                recipient_id: recipientId,
                message: messageText
            })
        });

        if (response.ok) {
            showSuccess("Message encrypted and sent successfully!");
            document.getElementById('message').value = '';
            setTimeout(() => window.location.href = '/', 1500);
        } else {
            const errorData = await response.json().catch(() => ({}));
            showError(`Failed to send message: ${errorData.error || 'Unknown error'}`);
        }

    } catch (error) {
        console.error("Error during encryption and sending:", error);
        showError("Network error sending message");
    }
}

// Event listener for compose form submission
const composeForm = document.getElementById('composeForm');
if (composeForm) {
    composeForm.addEventListener('submit', encryptAndSend);
}

// Event listener for message modal to trigger decryption
const messageModal = document.getElementById('messageModal');
if (messageModal) {
    messageModal.addEventListener('show.bs.modal', async function (event) {
        const button = event.relatedTarget;
        const messageId = button.getAttribute('data-message-id');
        
        const contentElement = document.getElementById('decryptedMessageContent');
        const errorElement = document.getElementById('decryptionError');
        
        contentElement.textContent = 'Decrypting...';
        errorElement.classList.add('d-none');
        
        try {
            const plaintext = await window.decryptMessage(messageId); // Use window.decryptMessage
            if (plaintext.startsWith('Decryption failed:')) {
                errorElement.textContent = plaintext;
                errorElement.classList.remove('d-none');
                contentElement.textContent = '';
            } else {
                contentElement.textContent = plaintext;
            }
        } catch (error) {
            errorElement.textContent = 'Error: ' + error.message;
            errorElement.classList.remove('d-none');
            contentElement.textContent = '';
        }
    });
}

// Event listener for key generation on register page (or a dedicated page)
const generateKeysButton = document.getElementById('generateKeysButton');
if (generateKeysButton) {
    generateKeysButton.addEventListener('click', generateKeyPair);
}