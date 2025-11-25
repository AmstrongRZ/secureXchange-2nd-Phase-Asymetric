# SecureXchange - Secure File Exchange with Asymmetric Key Distribution

A web-based secure file exchange system for organizations and consultants, featuring **hybrid encryption**: symmetric encryption (AES, DES, RC4) for fast file encryption and **asymmetric encryption (RSA)** for secure key distribution.

## Overview

SecureXchange enables:
- **Organizations** to upload and encrypt confidential reports/documents
- **Consultants** to request access to encrypted files
- **Secure key sharing** via RSA encryption - symmetric keys are encrypted with the consultant's public key before distribution
- **Complete audit trail** of encryption/decryption operations with performance metrics

## Security Architecture

### Hybrid Encryption Model
1. **File Encryption (Symmetric)**: Fast encryption of large files using AES-256, DES, or RC4
2. **Key Exchange (Asymmetric)**: Secure distribution of symmetric keys using RSA-2048 with OAEP padding

### Key Management
- **User Key Pairs**: Each user gets an RSA-2048 key pair on registration
- **Private Key Protection**: Private keys are encrypted with user's password using AES-GCM
- **Separate Key Storage**: Cryptographic keys stored in isolated NoSQL database (TinyDB)
- **Session Security**: Private keys decrypted only during active session, never persisted in plaintext

### Encryption Details
#### Symmetric Algorithms
- **AES-256**: 256-bit key, modes: CBC/CFB/OFB/CTR
- **DES**: 64-bit key (56-bit effective), modes: CBC/CFB/OFB/CTR
- **RC4**: Stream cipher, 128-bit key

#### Asymmetric Algorithm
- **RSA-2048**: PKCS#1 OAEP padding for key encryption

#### Key Derivation
- **KDF**: scrypt (N=2^14, r=8, p=1)
- **Salt**: Random 16 bytes per file
- **IV/Nonce**: Random per encryption operation

## Architecture

### User Roles
- **Organization**: Upload and encrypt files, approve access requests
- **Consultant**: Request access to files, decrypt using shared keys

### Access Request Workflow
1. **Consultant** browses organizations and requests access to specific files
2. **Organization** receives request notification
3. On **approval**:
   - System derives the symmetric key used for file encryption
   - Symmetric key is encrypted with consultant's RSA public key
   - Encrypted key stored in secure keystore
   - Consultant granted access in main database
4. **Consultant** decrypts:
   - Retrieves encrypted symmetric key
   - Decrypts it using their RSA private key
   - Uses symmetric key to decrypt the file

## Project Structure

```
SecureXchange/
├── app.py                      # Main Flask application
├── config.py                   # Configuration settings
├── requirements.txt            # Python dependencies
├── database.db                 # SQLite (users, files, access_requests, logs)
├── keystore.db                 # TinyDB NoSQL (RSA keys, encrypted symmetric keys)
├── utils/
│   ├── crypto_utils.py         # Symmetric encryption functions
│   ├── asymmetric_utils.py     # RSA key generation and encryption
│   ├── keystore_utils.py       # Secure key storage (TinyDB)
│   └── db_utils.py             # Database operations
├── templates/
│   ├── shared.html             # Base template
│   ├── index.html              # Landing page
│   ├── register.html           # Registration with role selection
│   ├── login.html              # Login page
│   ├── dashboard.html          # Role-based dashboard
│   ├── upload.html             # File upload (organizations only)
│   └── browse_organizations.html  # Browse & request access (consultants)
└── static/
    ├── style.css               # Modern dark theme UI
    └── uploads/                # Encrypted file storage (auto-created)
```

## Installation

### Prerequisites
- Python 3.10 or higher
- pip (latest version recommended)

### Setup (Windows)

1. **Clone or download the project**

2. **Install dependencies**:
```powershell
pip install -r requirements.txt
```

3. **Run the application**:
```powershell
python app.py
```

4. **Access the application**:
Open your browser to `http://127.0.0.1:5000/`

### Setup (Linux/Mac)

```bash
# Install dependencies
pip3 install -r requirements.txt

# Run application
python3 app.py
```

## Configuration

Configure via environment variables or edit `config.py`:

| Variable | Description | Default |
|----------|-------------|---------|
| `SECRET_KEY` | Flask session secret | Random on each start |
| `DATABASE_PATH` | SQLite database path | `./database.db` |
| `KEYSTORE_PATH` | NoSQL keystore path | `./keystore.db` |
| `UPLOAD_FOLDER` | Encrypted file storage | `./static/uploads` |
| `MAX_CONTENT_LENGTH` | Max upload size | 20MB |
| `RSA_KEY_SIZE` | RSA key size in bits | 2048 |

### Example Configuration (PowerShell)
```powershell
$env:SECRET_KEY = "your-secret-key-here"
$env:MAX_CONTENT_LENGTH = "52428800"  # 50MB
$env:RSA_KEY_SIZE = "2048"
python app.py
```

### Example Configuration (Bash)
```bash
export SECRET_KEY="your-secret-key-here"
export MAX_CONTENT_LENGTH="52428800"  # 50MB
python app.py
```

## How to Use Guide

### For Organizations

1. **Register** as an organization
   - Choose role: "Organization"
   - Password encrypts your private RSA key
   - RSA key pair generated automatically

2. **Login** with credentials
   - Enter password (decrypts private key)
   - Enter encryption passphrase (for file encryption)

3. **Upload Files**
   - Select algorithm: AES-256 / DES / RC4
   - Select mode: CBC / CFB / OFB / CTR
   - File encrypted with symmetric encryption
   - Ciphertext stored in database and file system

4. **Manage Access Requests**
   - View pending requests from consultants
   - **Approve**: Symmetric key encrypted with consultant's public key and shared
   - **Reject**: Deny access

### For Consultants

1. **Register** as a consultant
   - Choose role: "Consultant"
   - RSA key pair generated automatically

2. **Login** with credentials

3. **Browse Organizations**
   - View available encrypted files
   - Submit access request with optional message

4. **Decrypt Files** (after approval)
   - System decrypts symmetric key with your private key
   - File decrypted and downloaded automatically


1. **Transport Security**
   - Use HTTPS/TLS for all communications
   - Implement certificate pinning if applicable

2. **Application Security**
   - Enable CSRF protection (Flask-WTF)
   - Implement rate limiting (Flask-Limiter)
   - Add input validation and sanitization
   - Use prepared statements (already implemented)

3. **Key Management**
   - Implement key rotation policies
   - Use Hardware Security Module (HSM) for production keys
   - Implement key backup and recovery procedures
   - Consider using longer RSA keys (3072 or 4096 bits)

4. **Session Management**
   - Use secure session cookies (httponly, secure flags)
   - Implement session timeout
   - Add multi-factor authentication (MFA)

5. **Monitoring & Logging**
   - Centralized logging system
   - Real-time security monitoring
   - Intrusion detection system (IDS)
   - Regular security audits

6. **Database Security**
   - Encrypted database at rest
   - Regular backups with encryption
   - Database access controls
   - SQL injection prevention (already implemented)

## 📊 Performance Metrics

The dashboard displays performance statistics for all encryption/decryption operations:
- Average processing time (milliseconds)
- Average input/output sizes
- Operation counts by algorithm and mode

This allows comparison of:
- Algorithm performance (AES vs DES vs RC4)
- Mode performance (CBC vs CFB vs OFB vs CTR)
- Encryption vs decryption overhead

### Runtime Issues

**Upload rejected**:
- Check `MAX_CONTENT_LENGTH` setting
- Verify file extension is allowed (see `config.py`)

**Decryption fails**:
- **Owner**: Ensure same passphrase used for encryption
- **Consultant**: Ensure access was approved and keys were shared
- Check if private key is loaded in session (re-login if needed)

**Key generation fails**:
- Verify PyCryptodome installed correctly
- Check permissions on `keystore.db` file

**Access denied errors**:
- Verify user role matches the action (organizations upload, consultants request)
- Check if access request was approved

## 📚 Technical Documentation

### Database Schema

#### SQLite (database.db)
- **users**: id, username, password_hash, role, avatar_path
- **files**: id, owner_id, filename_original, storage_path, algorithm, mode, salt, iv_or_nonce, ciphertext, sizes, timestamps
- **shares**: file_id, shared_with_user_id, created_at
- **access_requests**: id, consultant_id, organization_id, file_id, status, message, timestamps
- **logs**: id, user_id, file_id, operation, algorithm, mode, performance metrics, timestamp

#### TinyDB (keystore.db)
- **keys**: user_id, public_key (hex), encrypted_private_key (hex)
- **shared_keys**: file_id, from_user_id, to_user_id, encrypted_symmetric_key (hex), algorithm, mode, salt, iv_or_nonce

### API Commands

| Route | Method | Description | Role |
|-------|--------|-------------|------|
| `/` | GET | Landing page | Public |
| `/register` | GET, POST | User registration | Public |
| `/login` | GET, POST | User authentication | Public |
| `/logout` | GET | End session | Authenticated |
| `/dashboard` | GET | Role-based dashboard | Authenticated |
| `/upload` | GET, POST | File upload & encrypt | Organization |
| `/browse_organizations` | GET | List organizations & files | Consultant |
| `/request_access` | POST | Request file access | Consultant |
| `/approve_request/<id>` | POST | Approve & share key | Organization |
| `/reject_request/<id>` | POST | Reject access request | Organization |
| `/decrypt/<file_id>` | GET | Decrypt & download file | Authorized users |
