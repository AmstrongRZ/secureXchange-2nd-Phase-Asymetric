import uuid
from pathlib import Path
from io import BytesIO

from flask import Flask, render_template, request, redirect, url_for, flash, session, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from config import SECRET_KEY, UPLOAD_FOLDER, ALLOWED_EXTENSIONS, MAX_CONTENT_LENGTH
from utils.db_utils import (
    init_db,
    create_user,
    get_user_by_username,
    get_user_by_id,
    list_organizations,
    list_consultants,
    add_file_record,
    list_files_by_owner,
    list_files_shared_with,
    get_file_by_id,
    add_share,
    user_has_access,
    add_log,
    get_performance_stats,
    create_access_request,
    get_access_request_by_id,
    list_access_requests_by_consultant,
    list_access_requests_by_organization,
    update_access_request_status,
    check_existing_request,
)
from utils.crypto_utils import encrypt_bytes, decrypt_bytes, decrypt_with_key, allowed_modes_for_algo
from utils.asymmetric_utils import (
    generate_rsa_keypair,
    encrypt_with_public_key,
    decrypt_with_private_key,
    encrypt_private_key,
    decrypt_private_key,
    encode_key_for_sharing,
    decode_shared_key,
)
from utils.keystore_utils import (
    store_user_keypair,
    get_user_public_key,
    get_user_encrypted_private_key,
    user_has_keypair,
    store_encrypted_symmetric_key,
    get_encrypted_symmetric_key,
)

from config import RSA_KEY_SIZE


app = Flask(__name__)
app.secret_key = SECRET_KEY
app.config['MAX_CONTENT_LENGTH'] = MAX_CONTENT_LENGTH

# Inisialization database pada startup (idempotent)
init_db()


def allowed_file(filename: str) -> bool:
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED_EXTENSIONS


@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')


@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        role = request.form.get('role', 'consultant')
        
        if not username or not password:
            flash('Username and password are required', 'danger')
            return redirect(url_for('register'))
        
        if role not in ['organization', 'consultant']:
            flash('Invalid role selected', 'danger')
            return redirect(url_for('register'))
        
        if get_user_by_username(username):
            flash('Username already exists', 'danger')
            return redirect(url_for('register'))
        
        pw_hash = generate_password_hash(password)
        avatar = request.files.get('avatar')
        avatar_path = None
        if avatar and avatar.filename and allowed_file(avatar.filename):
            filename = secure_filename(f"avatar_{uuid.uuid4().hex}_{avatar.filename}")
            dest = Path(UPLOAD_FOLDER) / filename
            avatar.save(dest)
            avatar_path = f"uploads/{filename}"
        
        user_id = create_user(username, pw_hash, role, avatar_path)
        if not user_id:
            flash('Registration failed', 'danger')
            return redirect(url_for('register'))
        
        # Generate RSA keypair for the user
        try:
            public_key, private_key = generate_rsa_keypair(RSA_KEY_SIZE)
            # Encrypt private key with user's password before storing
            encrypted_private_key = encrypt_private_key(private_key, password)
            store_user_keypair(user_id, public_key, encrypted_private_key)
            
            flash('Registration successful! RSA keypair generated. Please login.', 'success')
            return redirect(url_for('login'))
        except Exception as e:
            flash(f'Registration successful but key generation failed: {str(e)}', 'warning')
            return redirect(url_for('login'))
    
    return render_template('register.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        passphrase = request.form.get('passphrase', '')
        user = get_user_by_username(username)
        if not user or not check_password_hash(user['password_hash'], password):
            flash('Invalid credentials', 'danger')
            return redirect(url_for('login'))
        if not passphrase:
            flash('Encryption passphrase is required', 'danger')
            return redirect(url_for('login'))
        
        # Decrypt and store private key in session for current session
        try:
            encrypted_private_key = get_user_encrypted_private_key(user['id'])
            if encrypted_private_key:
                private_key_pem = decrypt_private_key(encrypted_private_key, password)
                session['private_key'] = private_key_pem.hex()  # Store as hex string
        except Exception:
            flash('Failed to decrypt private key. Check your password.', 'warning')
        
        session['user_id'] = user['id']
        session['username'] = user['username']
        session['role'] = user['role']
        session['passphrase'] = passphrase
        flash('Login successful', 'success')
        return redirect(url_for('dashboard'))
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    flash('Anda telah logout', 'info')
    return redirect(url_for('index'))


@app.route('/dashboard')
def dashboard():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    user_id = session['user_id']
    role = session.get('role', 'consultant')
    
    # Get user-specific data based on role
    if role == 'organization':
        own_files = list_files_by_owner(user_id)
        shared_files = list_files_shared_with(user_id)
        access_requests = list_access_requests_by_organization(user_id)
        pending_requests = [r for r in access_requests if r['status'] == 'pending']
    else:  # consultant
        own_files = []
        shared_files = list_files_shared_with(user_id)
        access_requests = list_access_requests_by_consultant(user_id)
        pending_requests = []
        # Get all organizations for request form
        organizations = list_organizations()
    
    stats = get_performance_stats()
    
    return render_template(
        'dashboard.html',
        own_files=own_files,
        shared_files=shared_files,
        stats=stats,
        role=role,
        access_requests=access_requests,
        pending_requests=pending_requests if role == 'organization' else [],
        organizations=organizations if role == 'consultant' else []
    )


@app.route('/upload', methods=['GET', 'POST'])
def upload():
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    # Only organizations can upload files
    if session.get('role') != 'organization':
        flash('Only organizations can upload files', 'danger')
        return redirect(url_for('dashboard'))
    
    if request.method == 'POST':
        if 'file' not in request.files:
            flash('Tidak ada file di request', 'danger')
            return redirect(request.url)
        file = request.files['file']
        if file.filename == '':
            flash('Nama file kosong', 'danger')
            return redirect(request.url)
        if not allowed_file(file.filename):
            flash('Tipe file tidak diizinkan', 'danger')
            return redirect(request.url)
        algorithm = request.form.get('algorithm', 'AES')
        mode = request.form.get('mode')
        if algorithm.upper() in {"AES", "DES"} and (mode is None or mode.upper() not in allowed_modes_for_algo(algorithm)):
            flash('Mode tidak valid untuk algoritma terpilih', 'danger')
            return redirect(request.url)
        if algorithm.upper() == "RC4":
            mode = None
        passphrase = session.get('passphrase')
        if not passphrase:
            flash('Passphrase sesi tidak ditemukan. Silakan login ulang.', 'danger')
            return redirect(url_for('login'))

        data = file.read()
        enc_res = encrypt_bytes(data, passphrase, algorithm, mode)

        file_id = uuid.uuid4().hex
        safe_name = secure_filename(file.filename)
        encrypted_filename = f"{file_id}_{safe_name}.bin"
        storage_path = Path(UPLOAD_FOLDER) / encrypted_filename
        with open(storage_path, 'wb') as f:
            f.write(enc_res.ciphertext)

        add_file_record(
            file_id=file_id,
            owner_id=session['user_id'],
            filename_original=safe_name,
            storage_path=f"uploads/{encrypted_filename}",
            algorithm=enc_res.algorithm,
            mode=enc_res.mode,
            salt=enc_res.salt,
            iv_or_nonce=enc_res.iv_or_nonce,
            ciphertext=enc_res.ciphertext,
            size_plain=enc_res.plaintext_size or 0,
            size_cipher=enc_res.ciphertext_size or 0,
        )

        add_log(
            user_id=session['user_id'],
            file_id=file_id,
            operation='encrypt',
            algorithm=enc_res.algorithm,
            mode=enc_res.mode,
            time_ms=enc_res.encrypt_time_ms,
            size_in=enc_res.plaintext_size,
            size_out=enc_res.ciphertext_size,
        )

        flash('File encrypted and stored successfully', 'success')
        return redirect(url_for('dashboard'))

    return render_template('upload.html')


@app.route('/share', methods=['POST'])
def share():
    """Legacy direct share - kept for backward compatibility"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    file_id = request.form.get('file_id')
    target_username = request.form.get('username')
    if not file_id or not target_username:
        flash('Incomplete input', 'danger')
        return redirect(url_for('dashboard'))
    target_user = get_user_by_username(target_username)
    if not target_user:
        flash('Target user not found', 'danger')
        return redirect(url_for('dashboard'))
    file_row = get_file_by_id(file_id)
    if not file_row or file_row['owner_id'] != session['user_id']:
        flash('You do not have permission to share this file', 'danger')
        return redirect(url_for('dashboard'))
    add_share(file_id, target_user['id'])
    flash('File shared successfully', 'success')
    return redirect(url_for('dashboard'))


@app.route('/request_access', methods=['POST'])
def request_access():
    """Consultant requests access to organization's file"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if session.get('role') != 'consultant':
        flash('Only consultants can request file access', 'danger')
        return redirect(url_for('dashboard'))
    
    organization_id = request.form.get('organization_id')
    file_id = request.form.get('file_id')
    message = request.form.get('message', '')
    
    if not organization_id or not file_id:
        flash('Incomplete request data', 'danger')
        return redirect(url_for('dashboard'))
    
    # Check if file exists and belongs to organization
    file_row = get_file_by_id(file_id)
    if not file_row or file_row['owner_id'] != int(organization_id):
        flash('File not found or does not belong to selected organization', 'danger')
        return redirect(url_for('dashboard'))
    
    # Check for existing request
    existing = check_existing_request(session['user_id'], file_id)
    if existing:
        flash(f'You already have a {existing["status"]} request for this file', 'warning')
        return redirect(url_for('dashboard'))
    
    # Create access request
    if create_access_request(session['user_id'], int(organization_id), file_id, message):
        flash('Access request sent successfully', 'success')
    else:
        flash('Failed to create access request', 'danger')
    
    return redirect(url_for('dashboard'))


@app.route('/browse_organizations')
def browse_organizations():
    """Consultants can browse organizations and their files"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if session.get('role') != 'consultant':
        flash('Only consultants can browse organizations', 'danger')
        return redirect(url_for('dashboard'))
    
    organizations = list_organizations()
    # Get files for each organization
    org_files = {}
    for org in organizations:
        org_files[org['id']] = list_files_by_owner(org['id'])
    
    return render_template('browse_organizations.html', organizations=organizations, org_files=org_files)


@app.route('/approve_request/<int:request_id>', methods=['POST'])
def approve_request(request_id: int):
    """Organization approves access request and shares encrypted key"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if session.get('role') != 'organization':
        flash('Only organizations can approve requests', 'danger')
        return redirect(url_for('dashboard'))
    
    # Get the request
    access_req = get_access_request_by_id(request_id)
    if not access_req or access_req['organization_id'] != session['user_id']:
        flash('Request not found or unauthorized', 'danger')
        return redirect(url_for('dashboard'))
    
    if access_req['status'] != 'pending':
        flash('Request already processed', 'warning')
        return redirect(url_for('dashboard'))
    
    # Get file and consultant info
    file_row = get_file_by_id(access_req['file_id'])
    consultant_public_key = get_user_public_key(access_req['consultant_id'])
    
    if not file_row or not consultant_public_key:
        flash('File or consultant key not found', 'danger')
        return redirect(url_for('dashboard'))
    
    passphrase = session.get('passphrase')
    if not passphrase:
        flash('Session passphrase not found. Please login again.', 'danger')
        return redirect(url_for('login'))
    
    try:
        # Derive symmetric key from passphrase (same as used for encryption)
        from Crypto.Protocol.KDF import scrypt
        symmetric_key = scrypt(
            passphrase.encode('utf-8'),
            file_row['salt'],
            32 if file_row['algorithm'] == 'AES' else (8 if file_row['algorithm'] == 'DES' else 16),
            N=2**14, r=8, p=1
        )
        
        # Encrypt symmetric key with consultant's public key
        encrypted_symmetric_key = encrypt_with_public_key(symmetric_key, consultant_public_key)
        
        # Store encrypted symmetric key in keystore
        store_encrypted_symmetric_key(
            file_id=access_req['file_id'],
            from_user_id=session['user_id'],
            to_user_id=access_req['consultant_id'],
            encrypted_key=encrypted_symmetric_key,
            algorithm=file_row['algorithm'],
            mode=file_row['mode'],
            salt=file_row['salt'],
            iv_or_nonce=file_row['iv_or_nonce']
        )
        
        # Grant access in main database
        add_share(access_req['file_id'], access_req['consultant_id'])
        
        # Update request status
        update_access_request_status(request_id, 'approved')
        
        flash('Access request approved and key shared securely', 'success')
    except Exception as e:
        flash(f'Failed to approve request: {str(e)}', 'danger')
    
    return redirect(url_for('dashboard'))


@app.route('/reject_request/<int:request_id>', methods=['POST'])
def reject_request(request_id: int):
    """Organization rejects access request"""
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    if session.get('role') != 'organization':
        flash('Only organizations can reject requests', 'danger')
        return redirect(url_for('dashboard'))
    
    access_req = get_access_request_by_id(request_id)
    if not access_req or access_req['organization_id'] != session['user_id']:
        flash('Request not found or unauthorized', 'danger')
        return redirect(url_for('dashboard'))
    
    if access_req['status'] != 'pending':
        flash('Request already processed', 'warning')
        return redirect(url_for('dashboard'))
    
    update_access_request_status(request_id, 'rejected')
    flash('Access request rejected', 'info')
    
    return redirect(url_for('dashboard'))


@app.route('/decrypt/<file_id>')
def decrypt_view(file_id: str):
    if 'user_id' not in session:
        return redirect(url_for('login'))
    
    file_row = get_file_by_id(file_id)
    if not file_row or not user_has_access(session['user_id'], file_row):
        flash('Access denied', 'danger')
        return redirect(url_for('dashboard'))
    
    is_owner = (file_row['owner_id'] == session['user_id'])
    
    try:
        if is_owner:
            # Owner uses their passphrase directly
            passphrase = session.get('passphrase')
            if not passphrase:
                flash('Session passphrase not found. Please login again.', 'danger')
                return redirect(url_for('login'))
            
            plaintext, dec_ms = decrypt_bytes(
                ciphertext=file_row['ciphertext'],
                passphrase=passphrase,
                algorithm=file_row['algorithm'],
                mode=file_row['mode'],
                salt=file_row['salt'],
                iv_or_nonce=file_row['iv_or_nonce'],
            )
        else:
            # Consultant: decrypt symmetric key first using their private key
            private_key_hex = session.get('private_key')
            if not private_key_hex:
                flash('Private key not found in session. Please login again.', 'danger')
                return redirect(url_for('login'))
            
            private_key_pem = bytes.fromhex(private_key_hex)
            
            # Get encrypted symmetric key from keystore
            key_data = get_encrypted_symmetric_key(file_id, session['user_id'])
            if not key_data:
                flash('Encrypted key not found. Access may not have been granted properly.', 'danger')
                return redirect(url_for('dashboard'))
            
            # Decrypt symmetric key using private key
            symmetric_key = decrypt_with_private_key(
                key_data['encrypted_symmetric_key'],
                private_key_pem
            )
            
            # Use symmetric key to decrypt file directly
            plaintext, dec_ms = decrypt_with_key(
                ciphertext=file_row['ciphertext'],
                symmetric_key=symmetric_key,
                algorithm=file_row['algorithm'],
                mode=file_row['mode'],
                iv_or_nonce=file_row['iv_or_nonce']
            )
        
        add_log(
            user_id=session['user_id'],
            file_id=file_id,
            operation='decrypt',
            algorithm=file_row['algorithm'],
            mode=file_row['mode'],
            time_ms=dec_ms,
            size_in=file_row['size_cipher'],
            size_out=len(plaintext),
        )
        
        return send_file(
            BytesIO(plaintext),
            as_attachment=True,
            download_name=file_row['filename_original'],
        )
    
    except Exception as e:
        import traceback
        error_details = traceback.format_exc()
        print(f"Decryption error for file {file_id} by user {session['user_id']}: {error_details}")
        
        add_log(
            user_id=session['user_id'],
            file_id=file_id,
            operation='decrypt_failed',
            algorithm=file_row['algorithm'],
            mode=file_row['mode'],
            time_ms=None,
            size_in=file_row['size_cipher'],
            size_out=None,
        )
        
        # Provide more helpful error messages
        error_msg = str(e)
        if 'padding' in error_msg.lower():
            flash('Decryption failed: Invalid padding. This may occur if the wrong key is used or data is corrupted.', 'danger')
        elif 'key' in error_msg.lower():
            flash(f'Decryption failed: Key error. {error_msg}', 'danger')
        else:
            flash(f'Decryption failed: {error_msg}', 'danger')
        
        return redirect(url_for('dashboard'))


if __name__ == '__main__':
    app.run(debug=True)
