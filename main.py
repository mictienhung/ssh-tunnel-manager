#!/usr/bin/env python3
"""SSH Tunnel Manager - a small Linux desktop frontend for OpenSSH."""
import os, sys, json, socket, tempfile, threading, subprocess, shutil
from copy import deepcopy
from pathlib import Path
from dataclasses import dataclass, field
from cryptography.fernet import Fernet, InvalidToken
from PySide6.QtCore import Qt, QProcess, QProcessEnvironment, QSignalBlocker, QTimer
from PySide6.QtWidgets import (QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QFormLayout, QLineEdit, QPushButton, QLabel, QListWidget, QListWidgetItem, QDialog,
    QDialogButtonBox, QMessageBox, QTableWidget, QTableWidgetItem, QHeaderView, QGroupBox,
    QSplitter, QPlainTextEdit, QCheckBox)

APP_DIR = Path.home() / '.config' / 'ssh-tunnel-manager'
CONFIG = APP_DIR / 'connections.json'
KEY_FILE = APP_DIR / 'secret.key'
TUNNEL_ENABLED_COLUMN = 0
TUNNEL_DESCRIPTION_COLUMN = 4

def load_cipher():
    """Load the random key that encrypts saved passwords, creating it on first launch."""
    try:
        # O_EXCL keeps an existing key: replacing it would make saved passwords unreadable.
        fd = os.open(KEY_FILE, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        return Fernet(KEY_FILE.read_bytes().strip())
    key = Fernet.generate_key()
    with os.fdopen(fd, 'wb') as key_file:
        key_file.write(key)
    return Fernet(key)

class PasswordDialog(QDialog):
    def __init__(self, username, host, parent=None, *, remember=False, save_error='', notice=''):
        super().__init__(parent)
        self.setWindowTitle('SSH Authentication')
        self.setModal(True)
        layout = QVBoxLayout(self)
        if notice:
            notice_label = QLabel(notice)
            notice_label.setTextFormat(Qt.PlainText)
            notice_label.setWordWrap(True)
            layout.addWidget(notice_label)
        layout.addWidget(QLabel(f'Enter SSH password for {username}@{host}'))
        self.password = QLineEdit(); self.password.setEchoMode(QLineEdit.Password)
        self.password.setPlaceholderText('Password')
        layout.addWidget(self.password)
        self.remember = QCheckBox('Save password (encrypted)')
        self.remember.setChecked(remember and not save_error)
        self.remember.setEnabled(not save_error)
        layout.addWidget(self.remember)
        if save_error:
            error_label = QLabel(f'Passwords cannot be saved: {save_error}')
            error_label.setTextFormat(Qt.PlainText)
            error_label.setWordWrap(True)
            layout.addWidget(error_label)
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self.accept); buttons.rejected.connect(self.reject)
        layout.addWidget(buttons)
        self.password.returnPressed.connect(self.accept)
        self.password.setFocus()
    def value(self): return self.password.text()

class AskpassBroker:
    """One-shot local Unix socket. Secret is sent to askpass helper, never argv/env/file."""
    def __init__(self, password, directory):
        self.password = password.encode('utf-8')
        self.path = str(Path(directory) / 'askpass.sock')
        self.server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.server.bind(self.path); os.chmod(self.path, 0o600); self.server.listen(1)
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
    def _serve(self):
        try:
            self.server.settimeout(90)
            conn, _ = self.server.accept()
            with conn:
                conn.sendall(self.password)
            self.password = b''
        except (OSError, TimeoutError):
            self.password = b''
        finally:
            try: self.server.close()
            except OSError: pass
    def close(self):
        self.password = b''
        try: self.server.close()
        except OSError: pass

ASKPASS_CODE = '''#!/usr/bin/env python3
import os, socket, sys
p = os.environ.get("SSH_TUNNEL_ASKPASS_SOCKET")
if not p: sys.exit(1)
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
try:
    s.connect(p)
    chunks=[]
    while True:
        b=s.recv(4096)
        if not b: break
        chunks.append(b)
    sys.stdout.buffer.write(b"".join(chunks) + b"\\n")
finally:
    s.close()
'''

@dataclass
class SSHSession:
    process: QProcess | None
    tempdir: str
    broker: AskpassBroker
    saved_password: str = ''  # Encrypted form, empty when the password was not saved.
    status: str = 'Connecting…'
    logs: list[str] = field(default_factory=list)


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__(); self.setWindowTitle('SSH Tunnel Manager'); self.resize(980, 680)
        # Profile objects retain their identity when edited or moved in the list.
        self.sessions: dict[int, SSHSession] = {}
        # Encrypted passwords the server refused; ask again instead of reusing them.
        self.rejected_passwords: set[str] = set()
        self.current = None
        APP_DIR.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.cipher = None
        self.cipher_error = ''
        try:
            self.cipher = load_cipher()
        except (OSError, ValueError) as error:
            self.cipher_error = f'cannot use {KEY_FILE} ({error})'
        self.connections = self.load_config()
        root = QWidget(); self.setCentralWidget(root); outer = QVBoxLayout(root)
        splitter = QSplitter(); outer.addWidget(splitter)
        left = QWidget(); ll = QVBoxLayout(left); ll.addWidget(QLabel('SSH Connections'))
        self.list = QListWidget(); ll.addWidget(self.list)
        buttons = QHBoxLayout(); self.add_btn = QPushButton('Add'); self.edit_btn = QPushButton('Edit'); self.del_btn = QPushButton('Delete')
        self.clone_btn = QPushButton('Clone')
        for b in (self.add_btn, self.edit_btn, self.clone_btn, self.del_btn): buttons.addWidget(b)
        ll.addLayout(buttons); splitter.addWidget(left)
        right = QWidget(); rl = QVBoxLayout(right)
        self.details = QLabel('Select a connection'); rl.addWidget(self.details)
        self.tunnels = QTableWidget(0, 5)
        self.tunnels.setHorizontalHeaderLabels(['Enabled', 'Local port', 'Remote host', 'Remote port', 'Description'])
        header = self.tunnels.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.Stretch)
        header.setSectionResizeMode(TUNNEL_ENABLED_COLUMN, QHeaderView.ResizeToContents)
        rl.addWidget(QLabel('Local port forwarding (-L)'))
        rl.addWidget(self.tunnels)
        tb = QHBoxLayout()
        self.add_tunnel_btn = QPushButton('Add tunnel')
        self.remove_tunnel_btn = QPushButton('Remove selected')
        self.enable_all_btn = QPushButton('Enable all')
        self.disable_all_btn = QPushButton('Disable all')
        tb.addWidget(self.add_tunnel_btn)
        tb.addWidget(self.remove_tunnel_btn)
        tb.addStretch()
        tb.addWidget(self.enable_all_btn)
        tb.addWidget(self.disable_all_btn)
        rl.addLayout(tb)
        self.tunnel_notice = QLabel('Forwarding changes apply on the next connection.')
        rl.addWidget(self.tunnel_notice)
        self.connect_btn=QPushButton('Connect'); self.disconnect_btn=QPushButton('Disconnect'); self.disconnect_btn.setEnabled(False)
        self.forget_btn = QPushButton('Forget saved password')
        cb=QHBoxLayout(); cb.addWidget(self.connect_btn); cb.addWidget(self.disconnect_btn); cb.addWidget(self.forget_btn); rl.addLayout(cb)
        self.status=QLabel('Disconnected'); rl.addWidget(self.status)
        self.logs=QPlainTextEdit(); self.logs.setReadOnly(True); self.logs.setPlaceholderText('SSH output and errors'); rl.addWidget(self.logs)
        splitter.addWidget(right); splitter.setSizes([260,700])
        self.add_btn.clicked.connect(self.add_connection); self.edit_btn.clicked.connect(self.edit_connection); self.del_btn.clicked.connect(self.delete_connection)
        self.clone_btn.clicked.connect(self.clone_connection)
        self.list.currentRowChanged.connect(self.select_connection); self.add_tunnel_btn.clicked.connect(self.add_tunnel); self.remove_tunnel_btn.clicked.connect(self.remove_tunnel)
        self.tunnels.itemChanged.connect(self.save_tunnel_item)
        self.enable_all_btn.clicked.connect(lambda: self.set_tunnels_enabled(True))
        self.disable_all_btn.clicked.connect(lambda: self.set_tunnels_enabled(False))
        self.connect_btn.clicked.connect(self.connect_ssh); self.disconnect_btn.clicked.connect(self.disconnect_ssh)
        self.forget_btn.clicked.connect(self.forget_password)
        self.refresh_list()
    def load_config(self):
        try:
            data=json.loads(CONFIG.read_text())
            return data if isinstance(data,list) else []
        except Exception: return []
    def save_config(self):
        tmp = CONFIG.with_suffix('.tmp')
        tmp.write_text(json.dumps(self.connections, indent=2))
        os.chmod(tmp, 0o600)
        tmp.replace(CONFIG)
    def refresh_list(self, select=0):
        self.list.clear()
        for c in self.connections: self.list.addItem(f"{c['name']}  —  {c['username']}@{c['host']}:{c['port']}")
        if self.connections: self.list.setCurrentRow(min(max(select,0),len(self.connections)-1))
        else: self.select_connection(-1)
    def selected_index(self): return self.list.currentRow()
    def select_connection(self,row):
        if row<0 or row>=len(self.connections):
            self.current = None
            self.details.setText('No connection selected')
            self.tunnels.setRowCount(0)
            self.update_tunnel_controls()
            self.show_session()
            return
        self.current=self.connections[row]; c=self.current
        self.details.setText(f"<b>{c['name']}</b> — {c['username']}@{c['host']}:{c['port']}")
        with QSignalBlocker(self.tunnels):
            self.tunnels.setRowCount(0)
            for row, tunnel in enumerate(c.get('tunnels', [])):
                self.tunnels.insertRow(row)
                enabled = QTableWidgetItem()
                enabled.setFlags((enabled.flags() | Qt.ItemIsUserCheckable) & ~Qt.ItemIsEditable)
                enabled.setCheckState(Qt.Checked if tunnel.get('enabled', True) else Qt.Unchecked)
                self.tunnels.setItem(row, TUNNEL_ENABLED_COLUMN, enabled)
                endpoint = (tunnel['local'], tunnel['remote_host'], tunnel['remote'])
                for column, value in enumerate(endpoint, start=1):
                    item = QTableWidgetItem(str(value))
                    item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                    self.tunnels.setItem(row, column, item)
                self.tunnels.setItem(row, TUNNEL_DESCRIPTION_COLUMN, QTableWidgetItem(tunnel.get('description', '')))
        self.update_tunnel_controls()
        self.show_session()

    def show_session(self):
        session = self.sessions.get(id(self.current))
        self.logs.setPlainText('\n'.join(session.logs) if session else '')
        self.update_session_controls(session)

    def update_session_controls(self, session):
        active = session is not None and session.process is not None
        self.status.setText(session.status if session else 'Disconnected')
        self.connect_btn.setEnabled(self.current is not None and not active)
        self.disconnect_btn.setEnabled(active and session.status != 'Disconnecting…')
        self.forget_btn.setEnabled(self.current is not None and bool(self.current.get('password')))
        self.clone_btn.setEnabled(self.current is not None)
        self.del_btn.setEnabled(self.current is not None and not active)
        self.tunnel_notice.setVisible(active)

    def update_tunnel_controls(self):
        tunnels = self.current.get('tunnels', []) if self.current is not None else []
        self.enable_all_btn.setEnabled(any(not tunnel.get('enabled', True) for tunnel in tunnels))
        self.disable_all_btn.setEnabled(any(tunnel.get('enabled', True) for tunnel in tunnels))

    def save_tunnel_item(self, item):
        if self.current is None:
            return
        if item.column() == TUNNEL_ENABLED_COLUMN:
            self.set_tunnels_enabled(item.checkState() == Qt.Checked, row=item.row())
        elif item.column() == TUNNEL_DESCRIPTION_COLUMN:
            self.current['tunnels'][item.row()]['description'] = item.text()
            self.save_config()

    def set_tunnels_enabled(self, enabled, *, row=None):
        if self.current is None:
            return
        tunnels = self.current.get('tunnels', [])
        rows = range(len(tunnels)) if row is None else (row,)
        changed_rows = [index for index in rows if tunnels[index].get('enabled', True) != enabled]
        if not changed_rows:
            return

        updated_tunnels = tunnels.copy()
        for index in changed_rows:
            updated_tunnels[index] = {**tunnels[index], 'enabled': enabled}
        self.current['tunnels'] = updated_tunnels
        save_error = None
        try:
            self.save_config()
        except OSError as error:
            self.current['tunnels'] = tunnels
            save_error = error

        with QSignalBlocker(self.tunnels):
            for index in changed_rows:
                checked = self.current['tunnels'][index].get('enabled', True)
                check_state = Qt.Checked if checked else Qt.Unchecked
                self.tunnels.item(index, TUNNEL_ENABLED_COLUMN).setCheckState(check_state)
        self.update_tunnel_controls()
        if save_error is not None:
            QMessageBox.warning(self, 'Could not save tunnel settings', str(save_error))

    def connection_dialog(self, data=None, *, title='SSH connection'):
        d=QDialog(self); d.setWindowTitle(title); form=QFormLayout(d)
        fields={}
        for key,label,default in [('name','Name',''),('host','Host / IP',''),('port','SSH port','22'),('username','Username','')]:
            w=QLineEdit(str((data or {}).get(key,default))); fields[key]=w; form.addRow(label,w)
        note=QLabel('Authentication: the password is requested when you connect. You can choose to save it encrypted on this computer.'); note.setWordWrap(True); form.addRow(note)
        bb=QDialogButtonBox(QDialogButtonBox.Save|QDialogButtonBox.Cancel); bb.accepted.connect(d.accept); bb.rejected.connect(d.reject); form.addRow(bb)
        if d.exec()!=QDialog.Accepted: return None
        result={k:w.text().strip() for k,w in fields.items()}
        if not all(result.values()) or not result['port'].isdigit() or not (1<=int(result['port'])<=65535):
            QMessageBox.warning(self,'Invalid connection','Please fill all fields and enter a valid SSH port.'); return None
        result['port']=int(result['port']); result['tunnels']=(data or {}).get('tunnels',[])
        return result
    def add_connection(self, *, template=None):
        title = 'Clone SSH connection' if template is not None else 'SSH connection'
        connection = self.connection_dialog(template, title=title)
        if connection is not None:
            self.connections.append(connection)
            self.save_config()
            self.refresh_list(len(self.connections) - 1)

    def clone_connection(self):
        if self.current is None:
            return
        template = deepcopy(self.current)
        base_name = f"{template['name']} (copy)"
        names = {connection['name'] for connection in self.connections}
        name = base_name
        number = 2
        while name in names:
            name = f'{base_name} {number}'
            number += 1
        template['name'] = name
        self.add_connection(template=template)

    def edit_connection(self):
        i=self.selected_index()
        if i<0: return
        d=self.connection_dialog(self.connections[i])
        if d:
            # Never send a saved password to a different server or account.
            if any(self.connections[i].get(k) != d[k] for k in ('host', 'port', 'username')):
                self.connections[i].pop('password', None)
            self.connections[i].update(d); self.save_config(); self.refresh_list(i)
    def delete_connection(self):
        i=self.selected_index()
        if i<0: return
        key = id(self.connections[i])
        session = self.sessions.get(key)
        if session is not None and session.process is not None:
            return
        if QMessageBox.question(self,'Delete','Delete this connection profile?')==QMessageBox.Yes:
            self.sessions.pop(key, None)
            self.connections.pop(i); self.save_config(); self.refresh_list(max(0,i-1))
    def add_tunnel(self):
        i=self.selected_index()
        if i<0: return
        d=QDialog(self); d.setWindowTitle('Add local forward'); f=QFormLayout(d); vals=[]
        for label,default in [('Local port','8180'),('Remote host (as seen by SSH server)','127.0.0.1'),('Remote port','8080')]:
            w=QLineEdit(default); vals.append(w); f.addRow(label,w)
        description = QLineEdit()
        f.addRow('Description (optional)', description)
        bb=QDialogButtonBox(QDialogButtonBox.Save|QDialogButtonBox.Cancel); bb.accepted.connect(d.accept); bb.rejected.connect(d.reject); f.addRow(bb)
        if d.exec()!=QDialog.Accepted:return
        local,host,remote=[x.text().strip() for x in vals]
        try:
            if not (1<=int(local)<=65535 and 1<=int(remote)<=65535 and host and '\n' not in host): raise ValueError()
        except ValueError: QMessageBox.warning(self,'Invalid tunnel','Enter valid ports and remote host.'); return
        self.connections[i].setdefault('tunnels', []).append({
            'local': int(local),
            'remote_host': host,
            'remote': int(remote),
            'description': description.text(),
            'enabled': True,
        })
        self.save_config(); self.select_connection(i)
    def remove_tunnel(self):
        i=self.selected_index(); r=self.tunnels.currentRow()
        if i<0 or r<0:return
        self.connections[i]['tunnels'].pop(r); self.save_config(); self.select_connection(i)
    def connect_ssh(self):
        c = self.current
        if c is None:
            return
        key = id(c)
        session = self.sessions.get(key)
        if session is not None and session.process is not None:
            return
        tunnels = c.get('tunnels', [])
        enabled_tunnels = [tunnel for tunnel in tunnels if tunnel.get('enabled', True)]
        if not enabled_tunnels:
            message = ('Enable at least one local port forward before connecting.' if tunnels
                       else 'Add at least one local port forward first.')
            QMessageBox.warning(self, 'No enabled tunnels', message)
            return
        if not shutil.which('ssh'):
            QMessageBox.critical(self,'OpenSSH missing','Install it with: sudo apt install openssh-client'); return
        saved = str(c.get('password') or '')
        notice = ''
        if saved in self.rejected_passwords:
            notice = 'The server refused the saved password.'
        elif saved:
            password = self.decrypt_password(saved)
            if password:
                self.start_ssh(c, enabled_tunnels, password, saved_password=saved)
                return
            notice = 'The saved password could not be decrypted.'
        self.prompt_password(c, enabled_tunnels, notice=notice)

    def decrypt_password(self, saved):
        """Return the saved password, or an empty string if this key cannot decrypt it."""
        if self.cipher is None:
            return ''
        try:
            return self.cipher.decrypt(saved.encode('utf-8')).decode('utf-8')
        except (InvalidToken, ValueError):
            return ''

    def prompt_password(self, c, enabled_tunnels, *, notice=''):
        dlg = PasswordDialog(c['username'], c['host'], self, remember=bool(c.get('password')),
                             save_error=self.cipher_error, notice=notice)
        if dlg.exec()!=QDialog.Accepted:return
        password=dlg.value()
        if not password: QMessageBox.warning(self,'Missing password','Password cannot be empty.'); return
        remember = dlg.remember.isChecked()
        # Drop the dialog's reference as soon as possible; Python strings cannot be reliably zeroized.
        dlg.password.clear()
        saved = ''
        if self.cipher is not None:  # Without the key, leave any saved password untouched.
            if remember:
                saved = self.cipher.encrypt(password.encode('utf-8')).decode('ascii')
            self.store_password(c, saved)
        self.start_ssh(c, enabled_tunnels, password, saved_password=saved)

    def store_password(self, c, saved):
        """Set a profile's encrypted password, or remove it when saved is empty."""
        previous = c.get('password')
        if not saved and previous is None:
            return
        if saved:
            c['password'] = saved
        else:
            del c['password']
        try:
            self.save_config()
        except OSError as error:
            if previous is None:
                c.pop('password', None)
            else:
                c['password'] = previous
            QMessageBox.warning(self, 'Could not update the saved password', str(error))

    def forget_password(self):
        if self.current is None:
            return
        self.store_password(self.current, '')
        self.update_session_controls(self.sessions.get(id(self.current)))

    def start_ssh(self, c, enabled_tunnels, password, *, saved_password):
        key = id(c)
        tempdir = None
        try:
            tempdir = tempfile.mkdtemp(prefix='ssh-tunnel-')
            helper = Path(tempdir) / 'askpass'
            helper.write_text(ASKPASS_CODE)
            helper.chmod(0o700)
            broker = AskpassBroker(password, tempdir)
        except OSError as error:
            if tempdir is not None:
                shutil.rmtree(tempdir, ignore_errors=True)
            QMessageBox.critical(self, 'SSH setup failed', str(error))
            return
        password=''
        args=['ssh','-N','-p',str(c['port']),'-o','StrictHostKeyChecking=yes','-o','BatchMode=no','-o','NumberOfPasswordPrompts=1','-o','ExitOnForwardFailure=yes','-o','ServerAliveInterval=30','-o','ServerAliveCountMax=3','-o','ConnectTimeout=15']
        for t in enabled_tunnels: args += ['-L',f"127.0.0.1:{t['local']}:{t['remote_host']}:{t['remote']}"]
        args += [f"{c['username']}@{c['host']}"]
        process = QProcess(self)
        session = SSHSession(process, tempdir, broker, saved_password)
        self.sessions[key] = session
        env = QProcessEnvironment.systemEnvironment()
        if getattr(sys, 'frozen', False):
            # OpenSSH and its askpass interpreter use the system libraries.
            if env.contains('LD_LIBRARY_PATH_ORIG'):
                env.insert('LD_LIBRARY_PATH', env.value('LD_LIBRARY_PATH_ORIG'))
            else:
                env.remove('LD_LIBRARY_PATH')
        env.insert('SSH_ASKPASS', str(helper))
        env.insert('SSH_ASKPASS_REQUIRE', 'force')
        env.insert('SSH_TUNNEL_ASKPASS_SOCKET', broker.path)
        env.insert('DISPLAY', env.value('DISPLAY', ':0'))
        process.setProcessEnvironment(env)
        process.readyReadStandardError.connect(
            lambda: self.append_session_log(key, session, process.readAllStandardError())
        )
        process.readyReadStandardOutput.connect(
            lambda: self.append_session_log(key, session, process.readAllStandardOutput())
        )
        process.started.connect(lambda: self.on_started(key, session))
        process.errorOccurred.connect(lambda error: self.on_error(key, session, error))
        process.finished.connect(lambda code, _: self.on_finished(key, session, code))
        self.show_session()
        process.start(args[0], args[1:])

    def append_session_log(self, key, session, output):
        message = output if isinstance(output, str) else bytes(output).decode(errors='replace').rstrip()
        if message:
            session.logs.append(message)
            if id(self.current) == key:
                self.logs.appendPlainText(message)

    def on_started(self, key, session):
        if session.status == 'Connecting…':
            self.set_session_status(key, session, 'SSH process running')

    def set_session_status(self, key, session, status):
        session.status = status
        if id(self.current) == key:
            self.update_session_controls(session)

    def on_error(self, key, session, error):
        self.append_session_log(key, session, session.process.errorString())
        if error == QProcess.FailedToStart:
            self.cleanup_session(key, session)

    def on_finished(self, key, session, code):
        self.append_session_log(key, session, session.process.readAllStandardError())
        self.append_session_log(key, session, session.process.readAllStandardOutput())
        # "Permission denied (methods)" is a refused login; a refused local port has no parenthesis.
        if session.saved_password and code == 255 and 'Permission denied (' in '\n'.join(session.logs):
            self.rejected_passwords.add(session.saved_password)
        self.append_session_log(key, session, f'SSH exited (code {code}).')
        self.cleanup_session(key, session)

    def disconnect_ssh(self):
        key = id(self.current)
        session = self.sessions.get(key)
        if session is None or session.process is None:
            return
        self.set_session_status(key, session, 'Disconnecting…')
        session.process.terminate()
        QTimer.singleShot(2500, lambda: self.kill_session(session))

    def kill_session(self, session):
        if session.process is not None and session.process.state() != QProcess.NotRunning:
            session.process.kill()

    def cleanup_session(self, key, session):
        session.process.deleteLater()
        session.process = None
        session.broker.close()
        shutil.rmtree(session.tempdir, ignore_errors=True)
        self.set_session_status(key, session, 'Disconnected')

    def closeEvent(self, event):
        active = [(key, session) for key, session in self.sessions.items() if session.process is not None]
        for _, session in active:
            session.process.terminate()
        for key, session in active:
            process = session.process
            if process is None:
                continue
            if not process.waitForFinished(2000) and session.process is not None:
                process.kill()
                process.waitForFinished(1000)
            if session.process is not None:
                self.cleanup_session(key, session)
        event.accept()

if __name__=='__main__':
    app=QApplication(sys.argv); app.setApplicationName('SSH Tunnel Manager')
    app.setDesktopFileName('ssh-tunnel-manager')
    w=MainWindow(); w.show(); sys.exit(app.exec())
