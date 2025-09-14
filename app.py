from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, login_required, logout_user, current_user
# from flask_socketio import SocketIO, emit, join_room, leave_room
from werkzeug.security import generate_password_hash, check_password_hash
import config
import os
import base64
from crypto_service import CryptoService
from double_ratchet import DoubleRatchet, RatchetState
from datetime import datetime
# from forms import MessageForm, LoginForm, RegisterForm  # Not currently used

app = Flask(__name__)
app.config.from_object(config.Config)
app.config['WTF_CSRF_ENABLED'] = True
db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'  # type: ignore
# socketio = SocketIO(app, cors_allowed_origins=["http://localhost:5000", "https://localhost:5000"])
crypto_service = CryptoService()
double_ratchet = DoubleRatchet(crypto_service)

class ConversationRatchet(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    conversation_id = db.Column(db.String(64), nullable=False)
    ratchet_state = db.Column(db.Text, nullable=False)  # JSON serialized ratchet state
    updated_at = db.Column(db.DateTime, server_default=db.func.now(), onupdate=db.func.now())
    
    __table_args__ = (db.UniqueConstraint('user_id', 'conversation_id'),)

def get_or_create_ratchet_state(user_id, conversation_id):
    """Get or create ratchet state for a conversation"""
    import json
    ratchet_record = ConversationRatchet.query.filter_by(
        user_id=user_id, conversation_id=conversation_id
    ).first()
    
    if ratchet_record:
        return json.loads(ratchet_record.ratchet_state)
    else:
        # Create new ratchet state
        state = {'send_count': 0, 'receive_count': 0}
        ratchet_record = ConversationRatchet(
            user_id=user_id,
            conversation_id=conversation_id,
            ratchet_state=json.dumps(state)
        )
        db.session.add(ratchet_record)
        db.session.commit()
        return state

def update_ratchet_state(user_id, conversation_id, state):
    """Update ratchet state in database"""
    import json
    ratchet_record = ConversationRatchet.query.filter_by(
        user_id=user_id, conversation_id=conversation_id
    ).first()
    
    if ratchet_record:
        state['send_count'] = state.get('send_count', 0) + 1
        ratchet_record.ratchet_state = json.dumps(state)
        db.session.commit()

def rotate_keys_if_needed(user):
    """Rotate keys if they're older than 7 days"""
    import base64
    if user.key_created_at and (datetime.now() - user.key_created_at).days > 7:
        try:
            # Generate new Kyber keypair
            keypair = crypto_service.generate_keypair()
            user.public_key = keypair['public_key']
            
            # Generate new DH keypair for Double Ratchet
            dh_keypair = double_ratchet.generate_ephemeral_keypair()
            user.dh_public_key = base64.b64encode(dh_keypair['public_key']).decode('utf-8')
            
            user.key_generation += 1
            user.key_created_at = datetime.now()
            db.session.commit()
            
            return {'private_key': keypair['private_key'], 'dh_private_key': base64.b64encode(dh_keypair['private_key']).decode('utf-8')}
        except Exception as e:
            print(f"Key rotation failed: {str(e)}")
            return None
    return None

# --- Database Models ---
class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    password_hash = db.Column(db.String(120), nullable=False)
    public_key = db.Column(db.Text, nullable=True)  # Store recipient's Kyber public key
    dh_public_key = db.Column(db.Text, nullable=True)  # X25519 public key for Double Ratchet
    key_generation = db.Column(db.Integer, default=1)
    key_created_at = db.Column(db.DateTime, server_default=db.func.now())

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

class Message(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    sender_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    recipient_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    conversation_id = db.Column(db.String(64), nullable=False)  # Hash of sorted participant IDs
    ciphertext = db.Column(db.Text, nullable=False)  # AES-encrypted message (Base64)
    kyber_ciphertext = db.Column(db.Text, nullable=False) # Kyber encapsulated secret (Base64)
    nonce = db.Column(db.Text, nullable=False)       # Nonce for AES-GCM
    tag = db.Column(db.Text, nullable=False)         # Authentication tag for AES-GCM
    ephemeral_public_key = db.Column(db.Text, nullable=True)  # Ephemeral public key for Double Ratchet
    message_number = db.Column(db.Integer, default=0)  # Message number in ratchet chain
    timestamp = db.Column(db.DateTime, server_default=db.func.now())
    read_status = db.Column(db.Boolean, default=False)  # Message read status

    sender = db.relationship('User', foreign_keys=[sender_id])
    recipient = db.relationship('User', foreign_keys=[recipient_id])
    
    @staticmethod
    def get_conversation_id(user1_id, user2_id):
        """Generate consistent conversation ID for two users"""
        import hashlib
        sorted_ids = sorted([str(user1_id), str(user2_id)])
        return hashlib.sha256('_'.join(sorted_ids).encode()).hexdigest()[:16]

# --- Flask-Login Loader ---
@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

# --- Routes (Stubs for now) ---
@app.route('/')
@login_required
def index():
    # Check if keys need rotation
    rotate_keys_if_needed(current_user)
    # Get all conversations for current user
    conversations = db.session.query(
        Message.conversation_id,
        db.func.max(Message.timestamp).label('last_message_time'),
        db.func.count(Message.id).label('message_count'),
        db.func.sum(db.case((Message.read_status.is_(False), 1), else_=0)).label('unread_count')
    ).filter(
        db.or_(Message.sender_id == current_user.id, Message.recipient_id == current_user.id)
    ).group_by(Message.conversation_id).order_by(db.desc('last_message_time')).all()
    
    # Get conversation details with optimized queries
    conversation_details = []
    if conversations:
        # Get all conversation IDs for batch queries
        conv_ids = [conv.conversation_id for conv in conversations]
        
        # Optimized query for latest messages only
        latest_messages_subquery = db.session.query(
            Message.conversation_id,
            db.func.max(Message.timestamp).label('max_timestamp')
        ).filter(Message.conversation_id.in_(conv_ids)).group_by(Message.conversation_id).subquery()
        
        sample_messages = {msg.conversation_id: msg for msg in 
                         Message.query.join(latest_messages_subquery, 
                         db.and_(Message.conversation_id == latest_messages_subquery.c.conversation_id,
                                Message.timestamp == latest_messages_subquery.c.max_timestamp)).all()}
        
        # Batch query for users
        user_ids = set()
        for conv in conversations:
            sample_msg = sample_messages.get(conv.conversation_id)
            if sample_msg:
                user_ids.add(sample_msg.sender_id)
                user_ids.add(sample_msg.recipient_id)
        
        users = {user.id: user for user in User.query.filter(User.id.in_(user_ids)).all()}
        
        for conv in conversations:
            sample_message = sample_messages.get(conv.conversation_id)
            if sample_message:
                other_user_id = sample_message.recipient_id if sample_message.sender_id == current_user.id else sample_message.sender_id
                other_user = users.get(other_user_id)
                
                conversation_details.append({
                    'conversation_id': conv.conversation_id,
                    'other_user': other_user,
                    'last_message_time': conv.last_message_time,
                    'message_count': conv.message_count,
                    'unread_count': conv.unread_count,
                    'latest_message': sample_message
                })
    
    return render_template('index.html', conversations=conversation_details)

@app.route('/compose')
@login_required
def compose():
    users = User.query.filter(User.id != current_user.id).all()
    return render_template('compose.html', users=users)

@app.route('/conversation/<conversation_id>')
@login_required
def view_conversation(conversation_id):
    # Verify user has access to this conversation
    sample_message = Message.query.filter_by(conversation_id=conversation_id).first()
    if not sample_message or (sample_message.sender_id != current_user.id and sample_message.recipient_id != current_user.id):
        flash('Conversation not found')
        return redirect(url_for('index'))
    
    # Get all messages in conversation
    messages = Message.query.filter_by(conversation_id=conversation_id).order_by(Message.timestamp.asc()).all()
    
    # Mark messages as read
    Message.query.filter_by(conversation_id=conversation_id, recipient_id=current_user.id).filter(Message.read_status.is_(False)).update({'read_status': True})
    db.session.commit()
    
    # Get other participant
    other_user_id = sample_message.recipient_id if sample_message.sender_id == current_user.id else sample_message.sender_id
    other_user = db.session.get(User, other_user_id)
    
    return render_template('conversation.html', messages=messages, other_user=other_user, conversation_id=conversation_id)

@app.route('/send', methods=['POST'])
@login_required
def send_message():
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': 'No data provided'}), 400
        
        recipient_id = data.get('recipient_id')
        message_text = data.get('message')
        
        if not recipient_id or not message_text:
            return jsonify({'error': 'Missing recipient_id or message'}), 400
        
        recipient = db.session.get(User, recipient_id)
        if not recipient:
            return jsonify({'error': 'Recipient not found'}), 404
        if not recipient.public_key:
            return jsonify({'error': 'Recipient not found or has no public key'}), 404
        
        conversation_id = Message.get_conversation_id(current_user.id, recipient.id)
        
        # Use Kyber + AES for true end-to-end encryption
        encap_result = crypto_service.encapsulate_secret(recipient.public_key)
        encrypt_result = crypto_service.encrypt_message(message_text, encap_result['shared_secret'])
        
        new_message = Message()
        new_message.sender_id = current_user.id
        new_message.recipient_id = recipient.id
        new_message.conversation_id = conversation_id
        new_message.ciphertext = encrypt_result['ciphertext']
        new_message.kyber_ciphertext = encap_result['ciphertext']
        new_message.nonce = encrypt_result['nonce']
        new_message.tag = encrypt_result['tag']
        new_message.ephemeral_public_key = None
        new_message.message_number = 0
        db.session.add(new_message)
        db.session.commit()
        
        print(f"Message sent from {current_user.id} to {recipient_id}, encrypted with recipient's public key")
        return jsonify({'message': 'Message sent successfully'}), 200
        
    except Exception as e:
        print(f"Send message error: {str(e)}")
        return jsonify({'error': str(e)}), 500

@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user and user.check_password(password):
            login_user(user)
            return redirect(url_for('index'))
        else:
            flash('Invalid username or password')
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('index'))
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        user = User.query.filter_by(username=username).first()
        if user:
            flash('Username already exists')
        else:
            try:
                # Generate Kyber512 keypair automatically
                keypair = crypto_service.generate_keypair()
                
                # Generate DH keypair for Double Ratchet
                dh_keypair = double_ratchet.generate_ephemeral_keypair()
                
                new_user = User()
                new_user.username = username
                new_user.set_password(password)
                new_user.public_key = keypair['public_key']
                new_user.dh_public_key = base64.b64encode(dh_keypair['public_key']).decode('utf-8')
                db.session.add(new_user)
                db.session.commit()
                
                # Auto-login the user
                login_user(new_user)
                
                # Store keys securely in session temporarily
                session['temp_private_key'] = keypair['private_key']
                session['temp_dh_key'] = base64.b64encode(dh_keypair['private_key']).decode('utf-8')
                
                flash('Registration successful! Please save your private keys.')
                return redirect(url_for('key_download'))
            except Exception as e:
                flash(f'Registration failed: {str(e)}')
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    return redirect(url_for('login'))

@app.route('/generate_keypair', methods=['POST'])
@login_required
def generate_keypair():
    try:
        keypair = crypto_service.generate_keypair()
        dh_keypair = double_ratchet.generate_ephemeral_keypair()
        
        current_user.public_key = keypair['public_key']
        current_user.dh_public_key = base64.b64encode(dh_keypair['public_key']).decode('utf-8')
        current_user.key_generation += 1
        current_user.key_created_at = datetime.now()
        db.session.commit()
        
        # Store keys securely in session temporarily
        session['temp_private_key'] = keypair['private_key']
        session['temp_dh_key'] = base64.b64encode(dh_keypair['private_key']).decode('utf-8')
        
        return jsonify({'message': 'Keys generated successfully'}), 200
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/user/<int:user_id>/public_key', methods=['GET'])
@login_required
def get_user_public_key(user_id):
    user = db.session.get(User, user_id)
    if not user or not user.public_key:
        return jsonify({'error': 'User or public key not found'}), 404
    return jsonify({'public_key': user.public_key}), 200

@app.route('/get_message_data/<int:message_id>', methods=['GET'])
@login_required
def get_message_data(message_id):
    """Get encrypted message data for client-side decryption only"""
    try:
        message = Message.query.filter(
            Message.id == message_id,
            db.or_(Message.sender_id == current_user.id, Message.recipient_id == current_user.id)
        ).first()
        
        if not message:
            return jsonify({'error': 'Message not found'}), 404
        
        # Only return data needed for client-side decryption
        return jsonify({
            'ciphertext': message.ciphertext,
            'nonce': message.nonce,
            'tag': message.tag,
            'kyber_ciphertext': message.kyber_ciphertext,
            'ephemeral_public_key': message.ephemeral_public_key,
            'message_number': message.message_number,
            'sender': message.sender.username,
            'timestamp': message.timestamp.isoformat()
        }), 200
        
    except Exception as e:
        print(f"Error fetching message data: {str(e)}")
        return jsonify({'error': 'Failed to fetch message data'}), 500





@app.route('/key_status')
@login_required
def key_status():
    return jsonify({
        'has_public_key': current_user.public_key is not None,
        'username': current_user.username,
        'user_id': current_user.id
    })

@app.route('/key_download')
@login_required
def key_download():
    # Keys should be retrieved from secure session, not URL params
    private_key = session.pop('temp_private_key', None)
    dh_key = session.pop('temp_dh_key', None)
    if not private_key:
        flash('No private key available')
        return redirect(url_for('index'))
    return render_template('key_download.html', private_key=private_key, dh_private_key=dh_key)

@app.route('/key_backup')
@login_required
def key_backup():
    return render_template('key_backup.html')

# Debug endpoint removed for security

# WebSocket event handlers commented out
# @socketio.on('join_conversation')
# def on_join_conversation(data):
#     if current_user.is_authenticated and data and 'conversation_id' in data:
#         conversation_id = data['conversation_id']
#         join_room(conversation_id)
#         emit('status', {'msg': f'{current_user.username} joined conversation'}, to=conversation_id)

# @socketio.on('leave_conversation')
# def on_leave_conversation(data):
#     if current_user.is_authenticated and data and 'conversation_id' in data:
#         conversation_id = data['conversation_id']
#         leave_room(conversation_id)
#         emit('status', {'msg': f'{current_user.username} left conversation'}, to=conversation_id)

# @socketio.on('new_message')
# def handle_new_message(data):
#     if current_user.is_authenticated and data and 'conversation_id' in data and 'timestamp' in data:
#         conversation_id = data['conversation_id']
#         emit('message_notification', {
#             'conversation_id': conversation_id,
#             'sender': current_user.username,
#             'timestamp': data['timestamp']
#         }, to=conversation_id, include_self=False)

if __name__ == '__main__':
    with app.app_context():
        db.create_all()
    app.run(debug=True, host='localhost', port=5000, ssl_context='adhoc')