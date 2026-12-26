#!/usr/bin/env python3
"""Firewall: Ajustes do Sistema ▸ Rede ▸ Firewall, no estilo do macOS, sobre o ufw.

- Interruptor principal (liga/desliga o ufw) e o texto de estado como no Mac.
- Opções…: "Bloquear todas as conexões de entrada", lista de serviços com Permitir/Bloquear e + / −
  (SSH, Bonjour/mDNS, SMB, KDE Connect ou uma porta avulsa) e "Ativar modo invisível" (não responde a ping).
- As mudanças passam pelo ajudante root macbook-firewall-ajuda via pkexec (senha lembrada por alguns minutos,
  como o cadeado do macOS). Ler o estado não pede senha na sessão local.
- SEGURANÇA: o Acesso remoto (SSH, 22/tcp) é a manutenção do MacBook. Ele aparece travado na lista e nem a
  janela nem o ajudante deixam bloqueá-lo ou removê-lo.
"""
import json
import os
import shlex
import shutil
import subprocess
import sys

try:
    import marca                      # comum/marca.py: nomes da marca ativa (Pomar, ou o pacote instalado)
except ImportError:
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'comum'))
    import marca
from PyQt5.QtCore import QPointF, QProcess, QRectF, QSize, QTimer, Qt, pyqtSignal
from PyQt5.QtGui import QColor, QFont, QIcon, QKeySequence, QLinearGradient, QPainter, QPainterPath, QPalette, QPen, \
    QPixmap, QPolygonF
from PyQt5.QtNetwork import QLocalServer, QLocalSocket
from PyQt5.QtWidgets import (QAction, QApplication, QComboBox, QDialog, QFrame, QHBoxLayout, QLabel, QMainWindow,
                             QMenu, QMessageBox, QPushButton, QScrollArea, QSpinBox, QVBoxLayout, QWidget)

__version__ = '1.0.0'
AZUL = QColor(10, 132, 255)
VERDE = QColor(52, 199, 89)
AJUDA = '/usr/local/libexec/macbook-firewall-ajuda'
SERVIDOR = 'macbook-firewall-' + str(os.getuid())
NOMES = {
    'ssh': 'Acesso remoto (SSH)',
    'mdns': 'Descoberta na rede (Bonjour/mDNS)',
    'smb': 'Compartilhamento de arquivos (SMB)',
    'kdeconnect': 'KDE Connect',
    'compartilhar': marca.texto('{compartilhar} (Tossbox/LocalSend)'),
}
SIMBOLOS = {'ssh': 'terminal', 'mdns': 'bonjour', 'smb': 'pasta', 'kdeconnect': 'celular', 'compartilhar': 'bonjour'}
TRAVADOS = ('ssh',)                      # não podem ser bloqueados nem removidos
TEXTO_LIGADO = 'O firewall está ativado. Conexões de entrada não autorizadas são bloqueadas.'
TEXTO_TODAS = 'O firewall está ativado e bloqueia todas as conexões de entrada, exceto as essenciais.'
TEXTO_DESLIGADO = 'O firewall está desativado. Todas as conexões de entrada são permitidas.'


def nome_servico(sid):
    if sid in NOMES:
        return NOMES[sid]
    if sid.startswith('porta:'):
        porta, _, proto = sid[6:].partition('/')
        porta = porta.replace('-', '–')
        tipo = {'tcp': 'TCP', 'udp': 'UDP', 'any': 'TCP e UDP'}.get(proto, proto.upper())
        return f'Porta {porta} ({tipo})'
    return sid


def id_porta(inicio, fim, proto):
    """Monta e valida o id de uma porta avulsa (o ajudante valida de novo)."""
    inicio, fim = int(inicio), int(fim or 0)
    if not 1 <= inicio <= 65535 or (fim and not inicio < fim <= 65535):
        raise ValueError('Porta fora do intervalo (1–65535).')
    if proto not in ('tcp', 'udp', 'any'):
        raise ValueError('Protocolo inválido.')
    if fim and proto == 'any':
        raise ValueError('Um intervalo de portas precisa de protocolo (TCP ou UDP).')
    if proto in ('tcp', 'any') and inicio <= 22 <= (fim or inicio):
        raise ValueError('A porta 22/tcp é do Acesso remoto (SSH), que já fica sempre permitido.')
    return f'porta:{inicio}' + (f'-{fim}' if fim else '') + f'/{proto}'


def texto_estado(est):
    if not est:
        return 'Lendo o estado do firewall…'
    if not est.get('ativo'):
        return TEXTO_DESLIGADO
    return TEXTO_TODAS if est.get('bloquear_todas') else TEXTO_LIGADO


def planejar(atual, desejado):
    """Comandos do ajudante para ir do estado atual ao desejado (ordem segura; o SSH nunca entra)."""
    cmds = []
    at_serv = {s['id']: s['acao'] for s in atual.get('servicos', [])}
    de_serv = dict(desejado.get('servicos', {}))
    for sid in TRAVADOS:                 # nunca mexe no SSH: só garante que fica permitido
        de_serv[sid] = 'allow'
        at_serv.setdefault(sid, 'allow')
    todas_at, todas_de = bool(atual.get('bloquear_todas')), bool(desejado.get('bloquear_todas'))
    if todas_at and not todas_de:
        cmds.append(['bloquear-todas', 'nao'])
    for sid in at_serv:
        if sid not in de_serv and sid not in TRAVADOS:
            cmds.append(['remover', sid])
    for sid, acao in de_serv.items():
        if sid in TRAVADOS or at_serv.get(sid) == acao:
            continue
        if todas_de and acao == 'allow' and sid not in ('mdns', 'compartilhar'):
            continue                     # com "Bloquear todas", permissões novas ficam de fora
        cmds.append(['permitir' if acao == 'allow' else 'bloquear', sid])
    if todas_de and not todas_at:
        cmds.append(['bloquear-todas', 'sim'])
    if bool(desejado.get('invisivel')) != bool(atual.get('invisivel')):
        cmds.append(['invisivel', 'sim' if desejado.get('invisivel') else 'nao'])
    return cmds


# ---------------------------------------------------------------- ajudante (pkexec)
class Ajudante:
    """Roda o macbook-firewall-ajuda sem travar a janela. MACBOOK_FIREWALL_AJUDA troca o comando (testes)."""

    def __init__(self):
        self.proc = None
        self.fila = []
        self.ao_fim = None
        self.ultimo = None

    def comando(self, args):
        trocado = os.environ.get('MACBOOK_FIREWALL_AJUDA')
        if trocado:
            return shlex.split(trocado) + list(args)
        return ['pkexec', AJUDA] + list(args)

    def ocupado(self):
        return self.proc is not None

    def rodar(self, lista, ao_fim):
        """lista: [[args], …] em sequência; para no primeiro erro. ao_fim(ok, estado|None, erro)."""
        if self.ocupado():
            return False
        self.fila = [list(a) for a in lista] or [['estado']]
        self.ao_fim = ao_fim
        self.ultimo = None
        self._proximo()
        return True

    def _proximo(self):
        args = self.fila.pop(0)
        cmd = self.comando(args)
        self.proc = QProcess()
        self.proc.finished.connect(self._terminou)
        self.proc.errorOccurred.connect(self._falhou)
        self.proc.start(cmd[0], cmd[1:])

    def _falhou(self, erro):
        if erro == QProcess.FailedToStart and self.proc:
            self.proc = None
            self._fim(False, None, 'Não foi possível iniciar o ajudante do firewall (pkexec).')

    def _terminou(self, codigo, _status):
        p, self.proc = self.proc, None
        if p is None:
            return
        saida = bytes(p.readAllStandardOutput()).decode('utf-8', 'replace').strip()
        erro = bytes(p.readAllStandardError()).decode('utf-8', 'replace').strip()
        if codigo != 0:
            if codigo in (126, 127) and 'pkexec' in self.comando([])[0]:
                erro = 'A autenticação foi cancelada. Nada foi alterado.'
            self._fim(False, None, erro or f'O ajudante terminou com erro ({codigo}).')
            return
        try:
            self.ultimo = json.loads(saida.splitlines()[-1]) if saida else self.ultimo
        except ValueError:
            pass
        if self.fila:
            self._proximo()
        else:
            self._fim(True, self.ultimo, '')

    def _fim(self, ok, est, erro):
        f, self.ao_fim, self.fila = self.ao_fim, None, []
        if f:
            f(ok, est, erro)


# ---------------------------------------------------------------- aparência
def tema_escuro():
    try:          # a escolha do usuário (macbook-aparencia) manda; a paleta é o plano B
        with open(os.path.expanduser('~/.config/macbook-aparencia')) as f:
            return f.read().strip() == 'escuro'
    except OSError:
        return QApplication.palette().color(QPalette.Window).lightness() < 128


def cores():
    if tema_escuro():
        return {'fundo': QColor(30, 30, 32), 'cartao': QColor(255, 255, 255, 14), 'borda': QColor(255, 255, 255, 22),
                'texto': QColor(236, 236, 240), 'sub': QColor(160, 160, 166), 'trilho': QColor(255, 255, 255, 40),
                'barra': QColor(44, 44, 47), 'linha': QColor(0, 0, 0, 110), 'sel': QColor(10, 132, 255, 90)}
    return {'fundo': QColor(236, 236, 238), 'cartao': QColor(255, 255, 255, 200), 'borda': QColor(0, 0, 0, 20),
            'texto': QColor(28, 28, 30), 'sub': QColor(110, 110, 116), 'trilho': QColor(0, 0, 0, 30),
            'barra': QColor(242, 242, 244), 'linha': QColor(0, 0, 0, 40), 'sel': QColor(10, 132, 255, 60)}


def icone_firewall(tam):
    """O ícone dos Ajustes: quadrado arredondado cinza com um muro de tijolos branco."""
    px = QPixmap(tam, tam)
    px.fill(Qt.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(tam / 100, tam / 100)
    g = QLinearGradient(0, 0, 0, 100)
    g.setColorAt(0, QColor(142, 142, 150))
    g.setColorAt(1, QColor(98, 98, 106))
    p.setPen(Qt.NoPen)
    p.setBrush(g)
    p.drawRoundedRect(QRectF(4, 4, 92, 92), 22, 22)
    p.setBrush(QColor(255, 255, 255))
    alt, esp = 12, 3.5
    for i in range(4):
        y = 26 + i * (alt + esp)
        tijolos = [(22, 48), (51.5, 78)] if i % 2 == 0 else [(22, 33), (36.5, 63.5), (67, 78)]
        for x0, x1 in tijolos:
            p.drawRoundedRect(QRectF(x0, y, x1 - x0, alt), 2.2, 2.2)
    p.end()
    return px


def simbolo(nome, cor, tam=18):
    """Símbolos de uma cor no estilo dos SF Symbols, sem depender do tema de ícones."""
    px = QPixmap(tam, tam)
    px.fill(Qt.transparent)
    p = QPainter(px)
    p.setRenderHint(QPainter.Antialiasing)
    p.scale(tam / 24, tam / 24)
    lapis = QPen(cor, 1.8, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin)
    p.setPen(lapis)
    p.setBrush(Qt.NoBrush)
    if nome == 'terminal':
        p.drawRoundedRect(QRectF(2.5, 4.5, 19, 15), 3, 3)
        p.drawPolyline(QPolygonF([QPointF(6.5, 9), QPointF(9.5, 12), QPointF(6.5, 15)]))
        p.drawLine(QPointF(11.5, 15), QPointF(16.5, 15))
    elif nome == 'bonjour':
        for r in (3.5, 7, 10.5):
            p.drawArc(QRectF(12 - r, 12 - r, 2 * r, 2 * r), 30 * 16, 120 * 16)
            p.drawArc(QRectF(12 - r, 12 - r, 2 * r, 2 * r), 210 * 16, 120 * 16)
        p.setPen(Qt.NoPen)
        p.setBrush(cor)
        p.drawEllipse(QPointF(12, 12), 1.8, 1.8)
    elif nome == 'pasta':
        cam = QPainterPath()
        cam.moveTo(2.5, 7)
        cam.lineTo(2.5, 19)
        cam.lineTo(21.5, 19)
        cam.lineTo(21.5, 8.5)
        cam.lineTo(11, 8.5)
        cam.lineTo(9, 5.5)
        cam.lineTo(3.5, 5.5)
        cam.closeSubpath()
        p.drawPath(cam)
    elif nome == 'celular':
        p.drawRoundedRect(QRectF(6.5, 2.5, 11, 19), 2.5, 2.5)
        p.drawLine(QPointF(10.5, 18.5), QPointF(13.5, 18.5))
    elif nome == 'porta':
        p.drawRoundedRect(QRectF(3, 6.5, 18, 11), 2, 2)
        for x in (7.5, 12, 16.5):
            p.drawLine(QPointF(x, 10), QPointF(x, 14))
    elif nome == 'cadeado':
        p.drawRoundedRect(QRectF(5, 10.5, 14, 10), 2, 2)
        p.drawArc(QRectF(8, 4, 8, 12), 0, 180 * 16)
        p.drawLine(QPointF(8, 10), QPointF(8, 10.5))
        p.drawLine(QPointF(16, 10), QPointF(16, 10.5))
    elif nome == 'mais':
        p.drawLine(QPointF(12, 6), QPointF(12, 18))
        p.drawLine(QPointF(6, 12), QPointF(18, 12))
    elif nome == 'menos':
        p.drawLine(QPointF(6, 12), QPointF(18, 12))
    p.end()
    return px


class Fundo(QWidget):
    """Fundo pintado à mão: o Kvantum ignora o fundo vindo de folha de estilo."""

    def paintEvent(self, e):
        p = QPainter(self)
        p.fillRect(self.rect(), cores()['fundo'])


class Faixa(QWidget):
    """Barra de título unificada, pintada à mão."""

    def __init__(self, titulo=''):
        super().__init__()
        self.titulo = titulo
        self.setFixedHeight(44)

    def paintEvent(self, e):
        p = QPainter(self)
        c = cores()
        p.fillRect(self.rect(), c['barra'])
        p.setPen(c['linha'])
        p.drawLine(0, self.height() - 1, self.width(), self.height() - 1)
        f = QFont(self.font())
        f.setPixelSize(15)
        f.setBold(True)
        p.setFont(f)
        p.setPen(c['texto'])
        p.drawText(QRectF(22, 0, self.width() - 44, self.height()), Qt.AlignLeft | Qt.AlignVCenter, self.titulo)


class Cartao(QWidget):
    """Grupo arredondado dos Ajustes do macOS."""

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = cores()
        p.setPen(QPen(c['borda'], 1))
        p.setBrush(c['cartao'])
        p.drawRoundedRect(QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5), 10, 10)


class Separador(QWidget):
    def __init__(self):
        super().__init__()
        self.setFixedHeight(1)

    def paintEvent(self, e):
        p = QPainter(self)
        p.fillRect(self.rect().adjusted(12, 0, -12, 0), cores()['borda'])


class Rotulo(QLabel):
    def __init__(self, texto='', tam=13, negrito=False, sub=False):
        super().__init__(texto)
        self.sub = sub
        f = self.font()
        f.setPixelSize(tam)
        f.setBold(negrito)
        self.setFont(f)
        self.atualizar_cor()

    def atualizar_cor(self):
        c = cores()['sub'] if self.sub else cores()['texto']
        self.setStyleSheet(f'color: {c.name()}; background: transparent;')


class Interruptor(QWidget):
    """O interruptor pequeno dos Ajustes do macOS."""
    alternado = pyqtSignal(bool)

    def __init__(self, nome=''):
        super().__init__()
        self.ligado = False
        self.setFixedSize(38, 22)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.StrongFocus)
        self.setAccessibleName(nome)

    def definir(self, v):
        self.ligado = bool(v)
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        if not self.isEnabled():
            p.setOpacity(0.45)
        r = QRectF(self.rect()).adjusted(1, 1, -1, -1)
        p.setPen(Qt.NoPen)
        p.setBrush(AZUL if self.ligado else cores()['trilho'])
        p.drawRoundedRect(r, r.height() / 2, r.height() / 2)
        d = r.height() - 4
        x = r.right() - d - 2 if self.ligado else r.left() + 2
        p.setBrush(QColor(0, 0, 0, 45))
        p.drawEllipse(QRectF(x, r.top() + 2.6, d, d))
        p.setBrush(QColor(255, 255, 255))
        p.drawEllipse(QRectF(x, r.top() + 2, d, d))

    def mouseReleaseEvent(self, e):
        if self.rect().contains(e.pos()) and self.isEnabled():
            self.alternar()

    def keyPressEvent(self, e):
        if e.key() in (Qt.Key_Space, Qt.Key_Return):
            self.alternar()
        else:
            super().keyPressEvent(e)

    def alternar(self):
        self.definir(not self.ligado)
        self.alternado.emit(self.ligado)


def linha_ajuste(titulo, sub, controle):
    """Linha de cartão: título (e explicação) à esquerda, controle à direita."""
    w = QWidget()
    h = QHBoxLayout(w)
    h.setContentsMargins(14, 10, 14, 10)
    v = QVBoxLayout()
    v.setSpacing(2)
    v.addWidget(Rotulo(titulo, 13))
    if sub:
        s = Rotulo(sub, 11, sub=True)
        s.setWordWrap(True)
        v.addWidget(s)
    h.addLayout(v, 1)
    h.addWidget(controle, 0, Qt.AlignVCenter)
    return w


# ---------------------------------------------------------------- Opções…
class LinhaServico(QWidget):
    clicada = pyqtSignal(object)

    def __init__(self, sid, acao):
        super().__init__()
        self.sid, self.selecionada = sid, False
        self.travada = sid in TRAVADOS
        self.setFixedHeight(46)
        h = QHBoxLayout(self)
        h.setContentsMargins(12, 4, 12, 4)
        h.setSpacing(10)
        self.icone = QLabel()
        self.icone.setFixedSize(22, 22)
        self.icone.setPixmap(simbolo(SIMBOLOS.get(sid, 'porta'), cores()['texto'], 22))
        h.addWidget(self.icone)
        nomes = QVBoxLayout()
        nomes.setSpacing(0)
        nomes.addWidget(Rotulo(nome_servico(sid), 13))
        if self.travada:
            nomes.addWidget(Rotulo(marca.texto('Necessário para a manutenção {do:maquina}'), 11, sub=True))
        h.addLayout(nomes, 1)
        self.combo = None
        if self.travada:
            cad = QLabel()
            cad.setPixmap(simbolo('cadeado', cores()['sub'], 16))
            cad.setToolTip(marca.texto('Sempre permitido: é por ele que {o:maquina} recebe manutenção.'))
            h.addWidget(cad)
            h.addWidget(Rotulo('Sempre permitido', 12, sub=True))
        else:
            self.combo = QComboBox()
            self.combo.addItem('Permitir conexões de entrada', 'allow')
            self.combo.addItem('Bloquear conexões de entrada', 'deny')
            self.combo.setCurrentIndex(0 if acao == 'allow' else 1)
            h.addWidget(self.combo)

    def acao(self):
        return 'allow' if self.travada else self.combo.currentData()

    def paintEvent(self, e):
        if self.selecionada:
            p = QPainter(self)
            p.setRenderHint(QPainter.Antialiasing)
            p.setPen(Qt.NoPen)
            p.setBrush(cores()['sel'])
            p.drawRoundedRect(QRectF(self.rect()).adjusted(4, 1, -4, -1), 6, 6)

    def mousePressEvent(self, e):
        self.clicada.emit(self)


class DialogoPorta(QDialog):
    """+ ▸ Outra Porta…"""

    def __init__(self, pai=None):
        super().__init__(pai)
        self.setWindowTitle('Adicionar Porta')
        self.sid = None
        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 16)
        lay.addWidget(Rotulo('Permitir conexões de entrada nesta porta:', 13, True))
        h = QHBoxLayout()
        h.addWidget(Rotulo('Porta', 12))
        self.inicio = QSpinBox()
        self.inicio.setRange(1, 65535)
        self.inicio.setValue(8080)
        h.addWidget(self.inicio)
        h.addWidget(Rotulo('até', 12, sub=True))
        self.fim = QSpinBox()
        self.fim.setRange(0, 65535)
        self.fim.setSpecialValueText('—')
        h.addWidget(self.fim)
        self.proto = QComboBox()
        for t, d in (('TCP', 'tcp'), ('UDP', 'udp'), ('TCP e UDP', 'any')):
            self.proto.addItem(t, d)
        h.addWidget(self.proto)
        lay.addLayout(h)
        self.aviso = Rotulo('', 11, sub=True)
        self.aviso.setWordWrap(True)
        lay.addWidget(self.aviso)
        b = QHBoxLayout()
        b.addStretch(1)
        canc = QPushButton('Cancelar')
        canc.clicked.connect(self.reject)
        ok = QPushButton('Adicionar')
        ok.setDefault(True)
        ok.clicked.connect(self.confirmar)
        b.addWidget(canc)
        b.addWidget(ok)
        lay.addLayout(b)

    def confirmar(self):
        try:
            self.sid = id_porta(self.inicio.value(), self.fim.value(), self.proto.currentData())
        except ValueError as e:
            self.aviso.setText(str(e))
            return
        self.accept()


class DialogoOpcoes(QDialog):
    def __init__(self, est, pai=None):
        super().__init__(pai)
        self.setWindowTitle('Opções do Firewall')
        self.setModal(True)
        self.resize(560, 520)
        self.est = est
        self.linhas = []
        self.escolhida = None
        self.pedir_porta = None              # testes trocam o diálogo de porta
        fundo = Fundo(self)
        raiz = QVBoxLayout(self)
        raiz.setContentsMargins(0, 0, 0, 0)
        raiz.addWidget(fundo)
        lay = QVBoxLayout(fundo)
        lay.setContentsMargins(20, 18, 20, 16)
        lay.setSpacing(10)

        c1 = Cartao()
        v1 = QVBoxLayout(c1)
        v1.setContentsMargins(0, 0, 0, 0)
        self.sw_todas = Interruptor('Bloquear todas as conexões de entrada')
        self.sw_todas.definir(est.get('bloquear_todas'))
        self.sw_todas.alternado.connect(lambda _v: self._habilitar())
        v1.addWidget(linha_ajuste('Bloquear todas as conexões de entrada',
                                  'Bloqueia todas as conexões, exceto as necessárias para os serviços básicos: o '
                                  'acesso remoto de manutenção (SSH) e a descoberta na rede (Bonjour).', self.sw_todas))
        lay.addWidget(c1)

        self.c2 = Cartao()
        v2 = QVBoxLayout(self.c2)
        v2.setContentsMargins(0, 6, 0, 6)
        v2.setSpacing(0)
        self.caixa = QWidget()
        self.caixa.setAttribute(Qt.WA_TranslucentBackground)
        self.lista = QVBoxLayout(self.caixa)
        self.lista.setContentsMargins(0, 0, 0, 0)
        self.lista.setSpacing(0)
        self.lista.addStretch(1)
        rolar = QScrollArea()
        rolar.setWidgetResizable(True)
        rolar.setFrameShape(QFrame.NoFrame)
        rolar.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        rolar.setWidget(self.caixa)
        rolar.viewport().setAutoFillBackground(False)
        rolar.setStyleSheet('QScrollArea { background: transparent; }')
        v2.addWidget(rolar, 1)
        v2.addWidget(Separador())
        bh = QHBoxLayout()
        bh.setContentsMargins(8, 4, 8, 0)
        bh.setSpacing(2)
        self.b_mais = QPushButton()
        self.b_menos = QPushButton()
        for b, n, d in ((self.b_mais, 'mais', 'Adicionar um serviço'), (self.b_menos, 'menos', 'Remover o serviço')):
            b.setIcon(QIcon(simbolo(n, cores()['texto'], 16)))
            b.setFixedSize(30, 24)
            b.setFlat(True)
            b.setToolTip(d)
            bh.addWidget(b)
        bh.addStretch(1)
        v2.addLayout(bh)
        lay.addWidget(self.c2, 1)

        c3 = Cartao()
        v3 = QVBoxLayout(c3)
        v3.setContentsMargins(0, 0, 0, 0)
        self.sw_invisivel = Interruptor('Ativar modo invisível')
        self.sw_invisivel.definir(est.get('invisivel'))
        v3.addWidget(linha_ajuste('Ativar modo invisível',
                                  marca.texto('{O:maquina} não responde a pedidos de ping (ICMP) feitos por outros na rede.'),
                                  self.sw_invisivel))
        lay.addWidget(c3)

        fim = QHBoxLayout()
        fim.addStretch(1)
        self.b_cancelar = QPushButton('Cancelar')
        self.b_ok = QPushButton('OK')
        self.b_ok.setDefault(True)
        self.b_cancelar.clicked.connect(self.reject)
        self.b_ok.clicked.connect(self.accept)
        fim.addWidget(self.b_cancelar)
        fim.addWidget(self.b_ok)
        lay.addLayout(fim)

        self.b_mais.clicked.connect(self.menu_mais)
        self.b_menos.clicked.connect(self.remover_escolhida)
        servs = list(est.get('servicos', []))
        if not any(s['id'] == 'ssh' for s in servs):
            servs.insert(0, {'id': 'ssh', 'acao': 'allow'})
        servs.sort(key=lambda s: (s['id'] != 'ssh', s['id'] not in NOMES, list(NOMES).index(s['id'])
                                  if s['id'] in NOMES else 0, s['id']))
        for s in servs:
            self.adicionar(s['id'], s['acao'])
        self._habilitar()

    # ----- lista
    def ids(self):
        return [l.sid for l in self.linhas]

    def adicionar(self, sid, acao='allow'):
        if sid in self.ids():
            return None
        l = LinhaServico(sid, acao)
        l.clicada.connect(self.escolher)
        self.lista.insertWidget(self.lista.count() - 1, l)
        self.linhas.append(l)
        self._habilitar()
        return l

    def escolher(self, l):
        for x in self.linhas:
            x.selecionada = x is l
            x.update()
        self.escolhida = l
        self._habilitar()

    def remover_escolhida(self):
        l = self.escolhida
        if not l or l.travada:
            return False
        self.linhas.remove(l)
        l.hide()
        l.deleteLater()
        self.escolhida = None
        self._habilitar()
        return True

    def disponiveis(self):
        return [s for s in NOMES if s not in self.ids()]

    def menu_mais(self):
        m = QMenu(self)
        for sid in self.disponiveis():
            m.addAction(QIcon(simbolo(SIMBOLOS[sid], cores()['texto'], 18)), NOMES[sid],
                        lambda sid=sid: self.adicionar(sid))
        if self.disponiveis():
            m.addSeparator()
        m.addAction('Outra Porta…', self.outra_porta)
        m.exec_(self.b_mais.mapToGlobal(self.b_mais.rect().bottomLeft()))

    def outra_porta(self):
        if self.pedir_porta:
            sid = self.pedir_porta()
        else:
            d = DialogoPorta(self)
            sid = d.sid if d.exec_() == QDialog.Accepted else None
        if sid:
            self.adicionar(sid)
        return sid

    def _habilitar(self):
        todas = self.sw_todas.ligado
        for l in self.linhas:
            if l.combo:
                l.combo.setEnabled(not todas)
        self.b_mais.setEnabled(not todas)
        self.b_menos.setEnabled(not todas and bool(self.escolhida) and not self.escolhida.travada)

    def desejado(self):
        return {'bloquear_todas': self.sw_todas.ligado, 'invisivel': self.sw_invisivel.ligado,
                'servicos': {l.sid: l.acao() for l in self.linhas}}


# ---------------------------------------------------------------- janela principal
class JanelaFirewall(QMainWindow):
    def __init__(self, ajudante=None):
        super().__init__()
        self.setWindowTitle('Firewall')
        self.setWindowIcon(QIcon.fromTheme('preferences-security-firewall', QIcon(icone_firewall(128))))
        self.resize(620, 220)
        self.setMinimumWidth(520)
        self.aj = ajudante or Ajudante()
        self.est = None
        self.erro = ''
        self.abrir_opcoes = None             # testes trocam o diálogo
        self.avisar = lambda t: QMessageBox.warning(self, 'Firewall', t)

        fundo = Fundo()
        self.setCentralWidget(fundo)
        v = QVBoxLayout(fundo)
        v.setContentsMargins(0, 0, 0, 0)
        v.setSpacing(0)
        v.addWidget(Faixa('Firewall'))
        corpo = QVBoxLayout()
        corpo.setContentsMargins(24, 20, 24, 18)
        corpo.setSpacing(10)

        cart = Cartao()
        h = QHBoxLayout(cart)
        h.setContentsMargins(14, 12, 14, 12)
        h.setSpacing(12)
        ic = QLabel()
        ic.setPixmap(icone_firewall(32))
        ic.setFixedSize(32, 32)
        h.addWidget(ic)
        h.addWidget(Rotulo('Firewall', 13), 1)
        self.chave = Interruptor('Firewall')
        self.chave.alternado.connect(self.alternar)
        h.addWidget(self.chave)
        corpo.addWidget(cart)

        self.r_estado = Rotulo('', 12, sub=True)
        self.r_estado.setWordWrap(True)
        corpo.addWidget(self.r_estado)
        self.r_ssh = Rotulo(marca.texto('O Acesso remoto (SSH) continua sempre permitido, para a manutenção {do:maquina}.'), 11,
                            sub=True)
        self.r_ssh.setWordWrap(True)
        corpo.addWidget(self.r_ssh)
        lin = QHBoxLayout()
        lin.addStretch(1)
        self.b_opcoes = QPushButton('Opções…')
        self.b_opcoes.clicked.connect(self.opcoes)
        lin.addWidget(self.b_opcoes)
        corpo.addLayout(lin)
        v.addLayout(corpo)
        self._menus()
        self.mostrar()
        QTimer.singleShot(0, self.atualizar)

    def _menus(self):
        mb = self.menuBar()
        arq = mb.addMenu('Arquivo')
        a = QAction('Fechar Janela', self)
        a.setShortcut(QKeySequence('Ctrl+W'))
        a.triggered.connect(self.close)
        arq.addAction(a)
        vis = mb.addMenu('Visualizar')
        a = QAction('Atualizar', self)
        a.setShortcut(QKeySequence('Ctrl+R'))
        a.triggered.connect(self.atualizar)
        vis.addAction(a)
        a = QAction('Opções do Firewall…', self)
        a.setShortcut(QKeySequence('Ctrl+,'))
        a.triggered.connect(self.opcoes)
        vis.addAction(a)
        aj = mb.addMenu('Ajuda')
        a = QAction('Sobre o Firewall', self)
        a.triggered.connect(lambda: QMessageBox.about(
            self, 'Firewall', f'Firewall {__version__}\n\nConfigura o ufw ' + marca.nome('estilo.ajustes') + '.\n'
                              'O Acesso remoto (SSH) fica sempre permitido.'))
        aj.addAction(a)

    # ----- estado
    def mostrar(self):
        e = self.est
        ocupado = self.aj.ocupado()
        self.chave.definir(bool(e and e.get('ativo')))
        self.chave.setEnabled(e is not None and not ocupado)
        self.b_opcoes.setEnabled(bool(e and e.get('ativo')) and not ocupado)
        self.r_estado.setText(self.erro or texto_estado(e))
        self._ajustar_altura()

    def _ajustar_altura(self):
        """Como o painel do macOS: a janela tem a altura do conteúdo (sem sobra embaixo) e não cresce na vertical."""
        c = self.centralWidget()
        h = c.layout().totalHeightForWidth(self.width()) if c.layout().hasHeightForWidth() else c.sizeHint().height()
        mb = self.menuBar()
        if mb.isVisible() and not mb.isNativeMenuBar():
            h += mb.sizeHint().height()
        self.setFixedHeight(max(h, 120))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        if e.oldSize().width() != e.size().width() and self.centralWidget():
            QTimer.singleShot(0, self._ajustar_altura)   # texto quebra diferente em outra largura

    def _recebeu(self, ok, est, erro):
        if est:
            self.est = est
        self.erro = ''
        self.mostrar()
        if not ok:
            if self.est is None:
                self.erro = 'Não foi possível ler o estado do firewall. ' + erro
                self.mostrar()
            else:
                self.avisar(erro)
                QTimer.singleShot(0, self.atualizar)       # mostra o estado real depois de um erro

    def atualizar(self):
        if self.aj.rodar([['estado']], self._recebeu):
            self.mostrar()

    def aplicar(self, cmds):
        if not cmds:
            return False
        if self.aj.rodar(cmds, self._recebeu):
            self.mostrar()
            return True
        return False

    def alternar(self, ligar):
        if not self.aplicar([['ligar' if ligar else 'desligar']]):
            self.mostrar()

    def opcoes(self):
        if not self.est or not self.est.get('ativo') or self.aj.ocupado():
            return
        if self.abrir_opcoes:
            desejado = self.abrir_opcoes(self.est)
        else:
            d = DialogoOpcoes(self.est, self)
            desejado = d.desejado() if d.exec_() == QDialog.Accepted else None
        if desejado is not None:
            self.aplicar(planejar(self.est, desejado))


# ---------------------------------------------------------------- início
def main():
    if '--version' in sys.argv:
        print(f'macbook-firewall {__version__}')
        return
    for k, v in (('XDG_CURRENT_DESKTOP', 'KDE'), ('KDE_FULL_SESSION', 'true'), ('KDE_SESSION_VERSION', '5')):
        os.environ.setdefault(k, v)
    QApplication.setAttribute(Qt.AA_EnableHighDpiScaling, True)
    app = QApplication(sys.argv)
    __import__('importlib.util').util.find_spec('macmenu') and __import__('macmenu').instalar(app)  # menu de texto do Mac
    s = QLocalSocket()                     # uma janela só: a segunda chamada traz a primeira para a frente
    s.connectToServer(SERVIDOR)
    if s.waitForConnected(300):
        s.write(b'mostrar')
        s.flush()
        s.waitForBytesWritten(300)
        return
    app.setApplicationName('Firewall')
    app.setDesktopFileName('macbook-firewall')
    app.setWindowIcon(QIcon.fromTheme('preferences-security-firewall', QIcon(icone_firewall(128))))
    j = JanelaFirewall()
    QLocalServer.removeServer(SERVIDOR)
    srv = QLocalServer()
    srv.listen(SERVIDOR)

    def focar():
        j.show()
        j.raise_()
        j.activateWindow()
        if shutil.which('wmctrl'):         # o KWin às vezes abre sem foco (prevenção de roubo de foco)
            QTimer.singleShot(250, lambda: subprocess.call(['wmctrl', '-ia', hex(int(j.winId()))],
                                                           stderr=subprocess.DEVNULL))

    srv.newConnection.connect(lambda: (srv.nextPendingConnection(), focar()))
    focar()
    sys.exit(app.exec_())


if __name__ == '__main__':
    main()
