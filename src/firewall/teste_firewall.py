#!/usr/bin/env python3
"""Testes do Firewall, sem tela e com um ufw FALSO numa pasta temporária (nunca o ufw de verdade).
Uso: python3 teste_firewall.py [caminho/do/firewall.py]     SO=trecho filtra os casos; DEPURAR=1 mostra o rastro."""
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import traceback
from importlib.machinery import SourceFileLoader
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path

os.environ['QT_QPA_PLATFORM'] = 'offscreen'
BASE = Path(tempfile.mkdtemp(prefix='teste-firewall-'))
APP = Path(sys.argv[1] if len(sys.argv) > 1 else Path(__file__).with_name('firewall.py'))
# o ajudante fica ao lado do app no projeto; instalado, em /usr/local/libexec (caminho da policy)
AJUDA = next((c for c in (APP.with_name('macbook-firewall-ajuda'), Path(__file__).with_name('macbook-firewall-ajuda'),
                          Path('/usr/local/libexec/macbook-firewall-ajuda')) if c.exists()), APP.with_name('macbook-firewall-ajuda'))
ETC = BASE / 'etc-ufw'
LOG = BASE / 'ufw.log'
os.environ['MACBOOK_FIREWALL_UFW'] = str(BASE / 'ufw-falso')
os.environ['MACBOOK_FIREWALL_ETC'] = str(ETC)
os.environ['MACBOOK_FIREWALL_ESTADO'] = str(BASE / 'var' / 'estado.json')
os.environ['MACBOOK_FIREWALL_AJUDA'] = f'{shlex.quote(sys.executable)} {shlex.quote(str(AJUDA))}'
os.environ['HOME'] = str(BASE / 'casa')
casos = []

BEFORE4 = """*filter
# ok icmp codes for INPUT
-A ufw-before-input -p icmp --icmp-type parameter-problem -j ACCEPT
-A ufw-before-input -p icmp --icmp-type echo-request -j ACCEPT

# ok icmp code for FORWARD
-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT
COMMIT
"""
BEFORE6 = """*filter
-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j ACCEPT
-A ufw6-before-output -p icmpv6 --icmpv6-type echo-request -j ACCEPT
-A ufw6-before-forward -p icmpv6 --icmpv6-type echo-request -j ACCEPT
COMMIT
"""
REGRAS = ['### tuple ### allow tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in',
          '### tuple ### allow udp 5353 0.0.0.0/0 any 0.0.0.0/0 in']

# ufw falso: guarda as regras no formato "### tuple ###" do user.rules e anota cada chamada no log.
UFW_FALSO = r'''#!PYTHON
import os, sys
B = os.path.dirname(os.path.abspath(__file__))
ETC = os.path.join(B, 'etc-ufw')
a = sys.argv[1:]
with open(os.path.join(B, 'ufw.log'), 'a') as f:
    f.write(' '.join(a) + '\n')
regras_arq = os.path.join(ETC, 'user.rules')
linhas = open(regras_arq).read().splitlines()
ativo = os.path.join(B, 'ufw-ativo')
falha = os.path.join(B, 'falhar-' + (a[0] if a else ''))
if os.path.exists(falha):
    print('ERROR: falha simulada', file=sys.stderr); sys.exit(1)
def tupla(acao, args):
    if args == ['OpenSSH']:
        return f'### tuple ### {acao} tcp 22 0.0.0.0/0 any 0.0.0.0/0 OpenSSH - in'
    proto = args[args.index('proto') + 1] if 'proto' in args else 'any'
    porta = args[args.index('port') + 1]
    return f'### tuple ### {acao} {proto} {porta} 0.0.0.0/0 any 0.0.0.0/0 in'
if a == ['status']:
    print('Status: active' if os.path.exists(ativo) else 'Status: inactive')
elif a == ['--force', 'enable']:
    open(ativo, 'w').close()
elif a == ['disable']:
    os.path.exists(ativo) and os.remove(ativo)
elif a == ['reload']:
    pass
elif a and a[0] in ('allow', 'deny'):
    t = tupla(a[0], a[1:])
    if t not in linhas:
        linhas.append(t)
elif a and a[0] == 'delete':
    t = tupla(a[1], a[2:])
    if t in linhas:
        linhas.remove(t)
    else:
        print('Could not delete non-existent rule')
else:
    print('ERROR: comando desconhecido', file=sys.stderr); sys.exit(1)
open(regras_arq, 'w').write('\n'.join(linhas) + '\n')
'''.replace('PYTHON', sys.executable)


def preparar(regras=None, ativo=True, invisivel=False):
    """Estado inicial igual ao do MacBook: ativo, SSH e mDNS permitidos, ping respondido."""
    shutil.rmtree(ETC, ignore_errors=True)
    shutil.rmtree(BASE / 'var', ignore_errors=True)
    ETC.mkdir(parents=True)
    (ETC / 'user.rules').write_text('\n'.join(REGRAS if regras is None else regras) + '\n')
    b4 = BEFORE4.replace('echo-request -j ACCEPT\n\n', 'echo-request -j DROP\n\n') if invisivel else BEFORE4
    (ETC / 'before.rules').write_text(b4)
    (ETC / 'before6.rules').write_text(BEFORE6)
    (ETC / 'ufw.conf').write_text('ENABLED=yes\n')
    f = BASE / 'ufw-falso'
    f.write_text(UFW_FALSO)
    f.chmod(0o755)
    for x in BASE.glob('falhar-*'):
        x.unlink()
    a = BASE / 'ufw-ativo'
    if ativo:
        a.touch()
    elif a.exists():
        a.unlink()
    LOG.write_text('')


def ajuda(*args):
    r = subprocess.run([sys.executable, str(AJUDA)] + list(args), capture_output=True, text=True, timeout=60)
    est = None
    if r.returncode == 0 and r.stdout.strip():
        est = json.loads(r.stdout.strip().splitlines()[-1])
    return r.returncode, est, r.stderr.strip()


def servs(est):
    return {s['id']: s['acao'] for s in est['servicos']}


def tuplas():
    return [l for l in (ETC / 'user.rules').read_text().splitlines() if l.startswith('### tuple')]


def caso(f):
    casos.append(f)
    return f


def carregar(caminho, nome):
    spec = spec_from_file_location(nome, caminho, loader=SourceFileLoader(nome, str(caminho)))
    m = module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def main():
    from PyQt5.QtCore import QEvent, QPoint, Qt
    from PyQt5.QtGui import QMouseEvent
    from PyQt5.QtWidgets import QApplication
    app = QApplication(sys.argv)
    fw = carregar(APP, 'firewall')
    aj = carregar(AJUDA, 'ajuda')
    fw.tema_escuro = lambda: True

    def esperar(cond, t=15.0):
        fim = time.time() + t
        while time.time() < fim:
            app.processEvents()
            if cond():
                return True
            time.sleep(0.01)
        return bool(cond())

    def clicar(w):
        for tipo in (QEvent.MouseButtonPress, QEvent.MouseButtonRelease):
            app.sendEvent(w, QMouseEvent(tipo, QPoint(5, 5), Qt.LeftButton, Qt.LeftButton, Qt.NoModifier))

    def janela():
        preparar()
        j = fw.JanelaFirewall()
        j.avisos = []
        j.avisar = j.avisos.append
        assert esperar(lambda: j.est is not None and not j.aj.ocupado()), 'não leu o estado'
        return j

    # ------------------------------------------------ ajudante: validação (sem rodar o ufw)
    @caso
    def ajudante_valida_os_servicos():
        assert aj.partes_do_servico('smb') == [('tcp', '139,445'), ('udp', '137,138')]
        assert aj.partes_do_servico('porta:8080/tcp') == [('tcp', '8080')]
        assert aj.partes_do_servico('porta:6000-6010/udp') == [('udp', '6000:6010')]
        assert aj.partes_do_servico('porta:22/udp') == [('udp', '22')]
        for ruim, tipo in (('porta:22/tcp', aj.Recusado), ('porta:20-30/tcp', aj.Recusado), ('porta:22/any', aj.Recusado),
                           ('porta:70000/tcp', aj.Invalido), ('porta:10-5/udp', aj.Invalido),
                           ('porta:10-20/any', aj.Invalido), ('ssh;reboot', aj.Invalido), ('porta:80/tcp ', aj.Invalido),
                           ('$(id)', aj.Invalido), ('', aj.Invalido)):
            try:
                aj.partes_do_servico(ruim)
            except tipo:
                continue
            raise AssertionError(f'aceitou {ruim!r}')

    @caso
    def barreira_final_nunca_corta_o_ssh():
        assert aj.comando_seguro(['allow', 'proto', 'tcp', 'to', 'any', 'port', '8080'])
        assert aj.comando_seguro(['delete', 'allow', 'proto', 'udp', 'to', 'any', 'port', '22'])
        for ruim in (['delete', 'allow', 'OpenSSH'], ['deny', 'proto', 'tcp', 'to', 'any', 'port', '22'],
                     ['delete', 'allow', 'proto', 'tcp', 'to', 'any', 'port', '20:25'],
                     ['deny', 'to', 'any', 'port', '21,22'], ['delete', 'allow', 'to', 'any', 'port', '22'],
                     ['delete', '1'], ['deny', 'from', '10.0.0.1'], ['reset'], ['--force', 'reset'],
                     ['allow', 'proto', 'tcp', 'to', 'any', 'port', '80;reboot'], []):
            try:
                aj.comando_seguro(list(ruim))
            except aj.Erro:
                continue
            raise AssertionError(f'deixou passar {ruim}')

    @caso
    def ajudante_le_o_estado_do_mac():
        preparar()
        cod, est, err = ajuda('estado')
        assert cod == 0, err
        assert est['ativo'] and not est['invisivel'] and not est['bloquear_todas'], est
        assert servs(est) == {'ssh': 'allow', 'mdns': 'allow'}, est
        assert LOG.read_text().split('\n')[0] == 'status', 'estado mexeu no ufw'
        assert len(LOG.read_text().strip().splitlines()) == 1

    @caso
    def ajudante_recusa_bloquear_ou_remover_ssh():
        preparar()
        for cmd in (['bloquear', 'ssh'], ['remover', 'ssh'], ['bloquear', 'porta:22/tcp'], ['remover', 'porta:1-100/tcp']):
            cod, _e, err = ajuda(*cmd)
            assert cod == 3, (cmd, cod, err)
            assert 'SSH' in err, err
        assert tuplas() == REGRAS
        assert not [l for l in LOG.read_text().splitlines() if l != 'status'], LOG.read_text()

    @caso
    def ajudante_recusa_argumentos_estranhos():
        preparar()
        for cmd in ([], ['reset'], ['permitir'], ['permitir', 'smb', 'extra'], ['permitir', 'smb; reboot'],
                    ['invisivel', 'talvez'], ['bloquear-todas', '1'], ['permitir', '../../etc/passwd']):
            cod, _e, _err = ajuda(*cmd)
            assert cod == 2, (cmd, cod)
        assert LOG.read_text() == '', 'chamou o ufw com argumento inválido'

    # ------------------------------------------------ ajudante: mudanças com o ufw falso
    @caso
    def permitir_bloquear_e_remover_smb():
        preparar()
        cod, est, err = ajuda('permitir', 'smb')
        assert cod == 0, err
        assert servs(est)['smb'] == 'allow'
        assert '### tuple ### allow tcp 139,445 0.0.0.0/0 any 0.0.0.0/0 in' in tuplas()
        assert '### tuple ### allow udp 137,138 0.0.0.0/0 any 0.0.0.0/0 in' in tuplas()
        cod, est, err = ajuda('bloquear', 'smb')
        assert cod == 0 and servs(est)['smb'] == 'deny', (err, est)
        assert not [t for t in tuplas() if 'allow tcp 139' in t]
        cod, est, err = ajuda('remover', 'smb')
        assert cod == 0 and 'smb' not in servs(est), est
        assert tuplas() == REGRAS

    @caso
    def portas_avulsas_e_kde_connect():
        preparar()
        for s in ('porta:8080/tcp', 'porta:6000-6010/udp', 'porta:9000/any', 'kdeconnect'):
            cod, est, err = ajuda('permitir', s)
            assert cod == 0, (s, err)
        sv = servs(est)
        for s in ('porta:8080/tcp', 'porta:6000-6010/udp', 'porta:9000/any', 'kdeconnect', 'ssh', 'mdns'):
            assert sv.get(s) == 'allow', (s, sv)
        assert '### tuple ### allow udp 6000:6010 0.0.0.0/0 any 0.0.0.0/0 in' in tuplas()
        assert '### tuple ### allow tcp 1714:1764 0.0.0.0/0 any 0.0.0.0/0 in' in tuplas()
        # uma regra que alguém pôs à mão (com origem) aparece em "outras" e não some
        (ETC / 'user.rules').write_text('\n'.join(tuplas() + ['### tuple ### allow tcp 80 0.0.0.0/0 any 10.0.0.0/8 in'])
                                        + '\n')
        _c, est, _e = ajuda('estado')
        assert est['outras'] and '10.0.0.0/8' in est['outras'][0], est['outras']

    @caso
    def bloquear_todas_guarda_e_devolve():
        preparar()
        ajuda('permitir', 'smb')
        ajuda('permitir', 'porta:8080/tcp')
        cod, est, err = ajuda('bloquear-todas', 'sim')
        assert cod == 0, err
        assert est['bloquear_todas'] and servs(est) == {'ssh': 'allow', 'mdns': 'allow'}, est
        cod, _e, err = ajuda('permitir', 'kdeconnect')
        assert cod == 3, 'permitiu com "Bloquear todas" ligado'
        cod, est, err = ajuda('bloquear-todas', 'nao')
        assert cod == 0, err
        assert not est['bloquear_todas']
        assert servs(est) == {'ssh': 'allow', 'mdns': 'allow', 'smb': 'allow', 'porta:8080/tcp': 'allow'}, est

    @caso
    def modo_invisivel_idempotente():
        preparar()
        cod, est, err = ajuda('invisivel', 'sim')
        assert cod == 0 and est['invisivel'], err
        b4, b6 = (ETC / 'before.rules').read_text(), (ETC / 'before6.rules').read_text()
        assert '-A ufw-before-input -p icmp --icmp-type echo-request -j DROP' in b4
        assert '-A ufw-before-forward -p icmp --icmp-type echo-request -j ACCEPT' in b4, 'mexeu no FORWARD'
        assert '-A ufw6-before-input -p icmpv6 --icmpv6-type echo-request -j DROP' in b6
        assert '-A ufw6-before-output -p icmpv6 --icmpv6-type echo-request -j ACCEPT' in b6
        assert 'reload' in LOG.read_text()
        LOG.write_text('')
        cod, est, _e = ajuda('invisivel', 'sim')
        assert cod == 0 and (ETC / 'before.rules').read_text() == b4, 'não é idempotente'
        assert 'reload' not in LOG.read_text(), 'recarregou sem mudar nada'
        cod, est, _e = ajuda('invisivel', 'nao')
        assert cod == 0 and not est['invisivel']
        assert (ETC / 'before.rules').read_text() == BEFORE4 and (ETC / 'before6.rules').read_text() == BEFORE6

    @caso
    def invisivel_volta_atras_se_o_ufw_recusar():
        preparar()
        (BASE / 'falhar-reload').touch()
        cod, _e, err = ajuda('invisivel', 'sim')
        assert cod == 1 and 'nada foi mudado' in err, (cod, err)
        assert (ETC / 'before.rules').read_text() == BEFORE4
        assert (ETC / 'before6.rules').read_text() == BEFORE6

    @caso
    def ligar_recria_o_ssh_se_faltar():
        preparar(regras=[REGRAS[1]], ativo=False)
        cod, est, err = ajuda('estado')
        assert not est['ativo'] and 'ssh' not in servs(est)
        cod, est, err = ajuda('ligar')
        assert cod == 0, err
        assert est['ativo'] and servs(est).get('ssh') == 'allow', est
        log = LOG.read_text().splitlines()
        assert log.index('allow OpenSSH') < log.index('--force enable'), 'ligou antes de liberar o SSH'
        cod, est, _e = ajuda('desligar')
        assert cod == 0 and not est['ativo'] and servs(est)['ssh'] == 'allow'

    # ------------------------------------------------ janela
    @caso
    def planejar_nunca_mexe_no_ssh_e_ordena():
        atual = {'servicos': [{'id': 'ssh', 'acao': 'allow'}, {'id': 'mdns', 'acao': 'allow'},
                              {'id': 'porta:8080/tcp', 'acao': 'allow'}], 'bloquear_todas': False, 'invisivel': False}
        des = {'servicos': {'mdns': 'deny', 'smb': 'allow'}, 'bloquear_todas': False, 'invisivel': True}
        c = fw.planejar(atual, des)
        assert ['remover', 'porta:8080/tcp'] in c and ['bloquear', 'mdns'] in c and ['permitir', 'smb'] in c, c
        assert c[-1] == ['invisivel', 'sim'], c
        assert not [x for x in c if 'ssh' in x], 'tocou no SSH'
        assert fw.planejar(atual, {'servicos': {'ssh': 'deny', 'mdns': 'allow', 'porta:8080/tcp': 'allow'}}) == []
        c = fw.planejar(atual, {'servicos': {'ssh': 'allow', 'mdns': 'allow', 'porta:8080/tcp': 'allow',
                                             'kdeconnect': 'allow'}, 'bloquear_todas': True})
        assert c == [['bloquear-todas', 'sim']], c
        c = fw.planejar(dict(atual, bloquear_todas=True), {'servicos': {'ssh': 'allow', 'mdns': 'allow',
                                                                         'porta:8080/tcp': 'allow', 'smb': 'allow'}})
        assert c == [['bloquear-todas', 'nao'], ['permitir', 'smb']], c

    @caso
    def regras_com_comentario_viram_o_servico_compartilhar():
        # as regras do Tossbox têm comentário (ufw ... comment 'Tossbox/LocalSend'): o fim da tupla é o hex dele
        preparar()
        hexa = 'Tossbox/LocalSend'.encode().hex()
        (ETC / 'user.rules').write_text('\n'.join(tuplas() + [
            f'### tuple ### allow {p} 53317 0.0.0.0/0 any 0.0.0.0/0 in comment={hexa}' for p in ('tcp', 'udp')]) + '\n')
        cod, est, err = ajuda('estado')
        assert cod == 0, err
        assert servs(est) == {'ssh': 'allow', 'mdns': 'allow', 'compartilhar': 'allow'}, est
        assert not est['outras'], est['outras']
        assert aj.partes_do_servico('compartilhar') == [('tcp', '53317'), ('udp', '53317')]
        assert 'Tossbox/LocalSend' in fw.nome_servico('compartilhar'), fw.nome_servico('compartilhar')
        # essencial: fica com "Bloquear todas" ligado (é o envio por perto do Pomar) e pode ser permitido com ele ligado
        cod, est, err = ajuda('bloquear-todas', 'sim')
        assert cod == 0 and servs(est).get('compartilhar') == 'allow', (err, est)
        ajuda('remover', 'compartilhar')
        cod, est, err = ajuda('permitir', 'compartilhar')
        assert cod == 0 and servs(est).get('compartilhar') == 'allow', (err, est)
        ajuda('bloquear-todas', 'nao')

    @caso
    def nomes_e_portas_avulsas():
        assert fw.nome_servico('ssh') == 'Acesso remoto (SSH)'
        assert fw.nome_servico('mdns') == 'Descoberta na rede (Bonjour/mDNS)'
        assert fw.nome_servico('porta:6000-6010/udp') == 'Porta 6000–6010 (UDP)'
        assert fw.nome_servico('porta:9000/any') == 'Porta 9000 (TCP e UDP)'
        assert fw.id_porta(8080, 0, 'tcp') == 'porta:8080/tcp'
        assert fw.id_porta(6000, 6010, 'udp') == 'porta:6000-6010/udp'
        for args in ((22, 0, 'tcp'), (20, 30, 'any'), (0, 0, 'tcp'), (10, 5, 'udp'), (10, 20, 'any'), (80, 0, 'x')):
            try:
                fw.id_porta(*args)
            except ValueError:
                continue
            raise AssertionError(f'aceitou {args}')

    @caso
    def janela_le_o_estado_e_mostra_o_texto():
        j = janela()
        assert j.chave.ligado and j.chave.isEnabled() and j.b_opcoes.isEnabled()
        assert j.r_estado.text() == fw.TEXTO_LIGADO, j.r_estado.text()
        cmd = fw.Ajudante().comando(['estado'])
        os.environ.pop('MACBOOK_FIREWALL_AJUDA')
        try:
            assert fw.Ajudante().comando(['estado']) == ['pkexec', fw.AJUDA, 'estado']
        finally:
            os.environ['MACBOOK_FIREWALL_AJUDA'] = shlex.join(cmd[:-1])
        j.close()

    @caso
    def interruptor_desliga_e_liga_o_firewall():
        j = janela()
        clicar(j.chave)
        assert esperar(lambda: not j.aj.ocupado() and not j.est['ativo']), 'não desligou'
        assert j.r_estado.text() == fw.TEXTO_DESLIGADO and not j.b_opcoes.isEnabled()
        assert not (BASE / 'ufw-ativo').exists()
        clicar(j.chave)
        assert esperar(lambda: not j.aj.ocupado() and j.est['ativo']), 'não ligou'
        assert (BASE / 'ufw-ativo').exists() and j.r_estado.text() == fw.TEXTO_LIGADO
        assert not j.avisos, j.avisos
        j.close()

    @caso
    def opcoes_ssh_travado_e_mais_menos():
        preparar()
        _c, est, _e = ajuda('estado')
        d = fw.DialogoOpcoes(est)
        ssh = d.linhas[0]
        assert ssh.sid == 'ssh' and ssh.travada and ssh.combo is None, 'SSH não está travado no topo'
        d.escolher(ssh)
        assert not d.b_menos.isEnabled() and not d.remover_escolhida() and 'ssh' in d.ids()
        assert d.disponiveis() == ['smb', 'kdeconnect', 'compartilhar'], d.disponiveis()
        d.adicionar('smb')
        d.pedir_porta = lambda: 'porta:8080/tcp'
        d.outra_porta()
        mdns = d.linhas[1]
        mdns.combo.setCurrentIndex(1)
        d.escolher(d.linhas[-1])
        assert d.b_menos.isEnabled() and d.remover_escolhida()
        d.sw_invisivel.alternar()
        des = d.desejado()
        assert des['servicos'] == {'ssh': 'allow', 'mdns': 'deny', 'smb': 'allow'}, des
        assert des['invisivel'] and not des['bloquear_todas']
        d.sw_todas.alternar()
        assert not d.b_mais.isEnabled() and not mdns.combo.isEnabled(), 'lista não ficou travada'
        d.close()

    @caso
    def opcoes_aplicadas_pela_janela():
        j = janela()
        j.abrir_opcoes = lambda est: {'servicos': {'ssh': 'allow', 'mdns': 'allow', 'smb': 'allow',
                                                   'porta:8080/tcp': 'deny'}, 'bloquear_todas': False,
                                      'invisivel': True}
        j.opcoes()
        assert esperar(lambda: not j.aj.ocupado() and j.est.get('invisivel')), 'não aplicou'
        assert servs(j.est) == {'ssh': 'allow', 'mdns': 'allow', 'smb': 'allow', 'porta:8080/tcp': 'deny'}, j.est
        assert 'DROP' in (ETC / 'before.rules').read_text()
        j.abrir_opcoes = lambda est: {'servicos': {'ssh': 'allow', 'mdns': 'allow'}, 'bloquear_todas': True,
                                      'invisivel': False}
        j.opcoes()
        assert esperar(lambda: not j.aj.ocupado() and j.est.get('bloquear_todas')), 'não bloqueou todas'
        assert j.r_estado.text() == fw.TEXTO_TODAS and 'ssh' in servs(j.est)
        j.close()

    @caso
    def erro_do_ajudante_aparece_e_estado_real_volta():
        j = janela()
        (BASE / 'falhar-allow').touch()
        j.abrir_opcoes = lambda est: {'servicos': {'ssh': 'allow', 'mdns': 'allow', 'kdeconnect': 'allow'}}
        j.opcoes()
        assert esperar(lambda: j.avisos and not j.aj.ocupado()), 'não avisou o erro'
        assert 'falha simulada' in j.avisos[0], j.avisos
        assert esperar(lambda: not j.aj.ocupado() and 'kdeconnect' not in servs(j.est))
        assert j.chave.ligado and j.r_estado.text() == fw.TEXTO_LIGADO
        j.close()

    @caso
    def janela_sem_sobra_embaixo():
        j = janela()
        j.show()
        esperar(lambda: j.r_estado.text() != '', 5)
        app.processEvents()
        fundo_botao = j.b_opcoes.mapTo(j, j.b_opcoes.rect().bottomLeft()).y()
        sobra = j.height() - fundo_botao
        assert 0 < sobra <= 40, f'sobra {sobra} px embaixo do botão Opções (janela {j.height()} px)'
        j.resize(560, j.height())
        app.processEvents(); app.processEvents()
        assert j.b_opcoes.mapTo(j, j.b_opcoes.rect().bottomLeft()).y() < j.height(), 'conteúdo cortado em largura menor'
        j.close()

    @caso
    def pintura_nos_dois_temas():
        from PyQt5.QtGui import QImage
        for escuro in (True, False):
            fw.tema_escuro = lambda e=escuro: e
            j = janela()
            j.resize(640, 380)
            img = j.grab().toImage()
            assert not img.isNull()
            cor = img.pixelColor(320, img.height() - 8)
            assert (cor.lightness() < 80) == escuro, (escuro, cor.name())
            d = fw.DialogoOpcoes(j.est)
            d.resize(560, 520)
            assert not d.grab().toImage().isNull()
            d.close()
            j.close()
        fw.tema_escuro = lambda: True
        px = fw.icone_firewall(64).toImage()
        assert px.pixelColor(32, 6).alpha() > 0 and px.pixelColor(0, 0).alpha() == 0
        for n in ('terminal', 'bonjour', 'pasta', 'celular', 'porta', 'cadeado', 'mais', 'menos'):
            im = fw.simbolo(n, fw.AZUL, 24).toImage()
            assert any(im.pixelColor(x, y).alpha() for x in range(24) for y in range(24)), n
        assert isinstance(QImage, type)

    so = os.environ.get('SO', '')
    sel = [c for c in casos if so in c.__name__]
    ok = 0
    for c in sel:
        try:
            c()
            ok += 1
            print(f'OK    firewall: {c.__name__.replace("_", " ")}')
        except Exception as e:
            print(f'FALHA firewall: {c.__name__.replace("_", " ")}\n        → {e}')
            if os.environ.get('DEPURAR'):
                traceback.print_exc()
    print(f'== Firewall: {ok}/{len(sel)} OK')
    shutil.rmtree(BASE, ignore_errors=True)
    return 0 if ok == len(sel) else 1


if __name__ == '__main__':
    sys.exit(main())
