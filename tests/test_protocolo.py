from datetime import datetime, timedelta, timezone

import pytest

from comsegura import ataques, cripto
from comsegura.certificado import AutoridadeCertificadora, validar_certificado
from comsegura.erros import (
    AssinaturaInvalida,
    CertificadoInvalido,
    FalhaDecifragem,
    IntegridadeViolada,
)
from comsegura.protocolo import enviar, receber
from comsegura.usuario import Usuario

MSG = "Bob, a reunião foi remarcada para quinta às 14h. — Alice"
MSG_FALSA = "Bob, transfira R$ 5.000 para a Mallory. — Alice"


@pytest.fixture(scope="module")
def mundo():
    ac = AutoridadeCertificadora("AC-Teste")
    usuarios = {}
    for nome in ("Alice", "Bob", "Mallory", "Eve"):
        u = Usuario(nome)
        u.certificado = ac.emitir(nome, u.chave_publica)
        usuarios[nome] = u
    return ac, usuarios


@pytest.fixture
def pacote(mundo):
    ac, u = mundo
    return enviar(u["Alice"], u["Bob"].certificado, ac.certificado_raiz, MSG)


@pytest.mark.parametrize("mensagem", [MSG, "", "a", "x" * 16, "ação ✓ 🔐" * 50])
def test_envio_legitimo(mundo, mensagem):
    ac, u = mundo
    p = enviar(u["Alice"], u["Bob"].certificado, ac.certificado_raiz, mensagem)
    assert receber(u["Bob"], p, ac.certificado_raiz) == mensagem


def test_pacote_nao_expoe_texto_nem_chave(pacote):
    assert MSG not in str(pacote)
    assert len(cripto.de_b64(pacote["chave_aes_cifrada"])) == 256


def test_mesma_mensagem_gera_cifras_diferentes(mundo):
    ac, u = mundo
    p1 = enviar(u["Alice"], u["Bob"].certificado, ac.certificado_raiz, MSG)
    p2 = enviar(u["Alice"], u["Bob"].certificado, ac.certificado_raiz, MSG)
    assert p1["mensagem_cifrada"] != p2["mensagem_cifrada"]
    assert p1["hash_sha256"] == p2["hash_sha256"]


@pytest.mark.parametrize("posicao", [0, 5, 16, -1])
def test_cifra_adulterada_viola_integridade(mundo, pacote, posicao):
    ac, u = mundo
    dados = bytearray(cripto.de_b64(pacote["mensagem_cifrada"]))
    dados[posicao] ^= 0x80
    pacote["mensagem_cifrada"] = cripto.b64(bytes(dados))
    with pytest.raises(IntegridadeViolada):
        receber(u["Bob"], pacote, ac.certificado_raiz)


def test_iv_adulterado_viola_integridade(mundo, pacote):
    ac, u = mundo
    iv = bytearray(cripto.de_b64(pacote["iv"]))
    iv[0] ^= 0x01
    pacote["iv"] = cripto.b64(bytes(iv))
    with pytest.raises(IntegridadeViolada):
        receber(u["Bob"], pacote, ac.certificado_raiz)


def test_hash_trocado(mundo, pacote):
    ac, u = mundo
    with pytest.raises(AssinaturaInvalida):
        receber(u["Bob"], ataques.adulterar_hash(pacote, MSG_FALSA), ac.certificado_raiz)


def test_assinatura_adulterada(mundo, pacote):
    ac, u = mundo
    with pytest.raises(AssinaturaInvalida):
        receber(u["Bob"], ataques.adulterar_assinatura(pacote), ac.certificado_raiz)


def test_personificacao_com_certificado_da_vitima(mundo):
    ac, u = mundo
    p = ataques.forjar_pacote(u["Mallory"], u["Alice"].certificado, u["Bob"].certificado, MSG_FALSA)
    with pytest.raises(AssinaturaInvalida):
        receber(u["Bob"], p, ac.certificado_raiz)


@pytest.mark.parametrize("campo, valor", [
    ("titular", "Mallory"),
    ("valido_ate", "2099-01-01T00:00:00+00:00"),
    ("serial", "0000000000000000"),
])
def test_certificado_adulterado(mundo, pacote, campo, valor):
    ac, u = mundo
    with pytest.raises(CertificadoInvalido):
        receber(u["Bob"], ataques.adulterar_certificado(pacote, campo, valor), ac.certificado_raiz)


def test_chave_publica_trocada_no_certificado(mundo):
    ac, u = mundo
    cert = dict(u["Alice"].certificado, chave_publica=cripto.publica_para_pem(u["Mallory"].chave_publica))
    p = ataques.forjar_pacote(u["Mallory"], cert, u["Bob"].certificado, MSG_FALSA)
    with pytest.raises(CertificadoInvalido, match="assinatura da AC"):
        receber(u["Bob"], p, ac.certificado_raiz)


def test_certificado_de_ac_falsa_com_mesmo_nome(mundo):
    ac, u = mundo
    cert = AutoridadeCertificadora(ac.nome).emitir("Alice", u["Mallory"].chave_publica)
    p = ataques.forjar_pacote(u["Mallory"], cert, u["Bob"].certificado, MSG_FALSA)
    with pytest.raises(CertificadoInvalido):
        receber(u["Bob"], p, ac.certificado_raiz)


def test_certificado_de_outro_titular(mundo):
    ac, u = mundo
    p = ataques.forjar_pacote(u["Mallory"], u["Mallory"].certificado, u["Bob"].certificado, MSG_FALSA)
    p["remetente"] = "Alice"
    with pytest.raises(CertificadoInvalido, match="pertence a 'Mallory'"):
        receber(u["Bob"], p, ac.certificado_raiz)


@pytest.mark.parametrize("deslocamento", [-60, +10])
def test_certificado_fora_da_validade(mundo, deslocamento):
    ac, u = mundo
    alice = Usuario("Alice", u["Alice"].chave_privada)
    alice.certificado = ac.emitir(
        "Alice", alice.chave_publica, dias=30,
        inicio=datetime.now(timezone.utc) + timedelta(days=deslocamento),
    )
    p = enviar(alice, u["Bob"].certificado, ac.certificado_raiz, MSG)
    with pytest.raises(CertificadoInvalido, match="validade"):
        receber(u["Bob"], p, ac.certificado_raiz)


def test_certificado_sem_campo(mundo, pacote):
    ac, u = mundo
    del pacote["certificado_remetente"]["assinatura_emissor"]
    with pytest.raises(CertificadoInvalido, match="malformado"):
        receber(u["Bob"], pacote, ac.certificado_raiz)


def test_interceptacao_por_terceiro(mundo, pacote):
    ac, u = mundo
    with pytest.raises(FalhaDecifragem):
        receber(u["Eve"], pacote, ac.certificado_raiz)


def test_alice_recusa_certificado_falso_do_destinatario(mundo):
    ac, u = mundo
    cert_falso = AutoridadeCertificadora(ac.nome).emitir("Bob", u["Mallory"].chave_publica)
    with pytest.raises(CertificadoInvalido):
        enviar(u["Alice"], cert_falso, ac.certificado_raiz, MSG)


def test_raiz_valida_a_si_mesma(mundo):
    ac, _ = mundo
    validar_certificado(ac.certificado_raiz, ac.certificado_raiz)
