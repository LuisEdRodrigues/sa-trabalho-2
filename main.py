import argparse
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

from comsegura import armazenamento, ataques, cripto
from comsegura.certificado import AutoridadeCertificadora
from comsegura.erros import (
    AssinaturaInvalida,
    CertificadoInvalido,
    ErroSeguranca,
    FalhaDecifragem,
    IntegridadeViolada,
)
from comsegura.protocolo import enviar, receber
from comsegura.usuario import Usuario

NOME_AC = "AC-UTFPR-SA28S"
MENSAGEM_PADRAO = "Bob, a senha do cofre foi trocada para 7391. Não repasse a ninguém. — Alice"


def titulo(texto: str) -> None:
    print(f"\n{'=' * 72}\n{texto}\n{'=' * 72}")


def log_passo(etapa: str, detalhe: str) -> None:
    print(f"  [ok] {etapa:<11} {detalhe}")


def resumo_pacote(pacote: dict) -> None:
    for campo in ("remetente", "destinatario", "chave_aes_cifrada", "iv", "mensagem_cifrada", "hash_sha256", "assinatura"):
        valor = str(pacote[campo])
        print(f"  {campo:<19} {valor[:44]}{'...' if len(valor) > 44 else ''}")
    cert = pacote["certificado_remetente"]
    print(f"  {'certificado':<19} titular={cert['titular']} emissor={cert['emissor']} serial={cert['serial']}")


def tentar_receber(destinatario: Usuario, pacote: dict, raiz: dict) -> ErroSeguranca | None:
    try:
        mensagem = receber(destinatario, pacote, raiz, log=log_passo)
    except ErroSeguranca as e:
        print(f"  [X]  REJEITADO  {type(e).__name__}: {e}")
        return e
    print(f"  ==>  {destinatario.nome} leu: \"{mensagem}\"")
    return None


def cmd_setup(_args) -> None:
    ac = AutoridadeCertificadora(NOME_AC)
    armazenamento.salvar_ac(ac)
    print(f"AC '{NOME_AC}' criada (certificado raiz em dados/ac/certificado_raiz.json)")
    for nome in ("Alice", "Bob", "Mallory"):
        usuario = Usuario(nome)
        usuario.certificado = ac.emitir(nome, usuario.chave_publica)
        armazenamento.salvar_usuario(usuario)
        print(f"{nome}: par RSA-2048 gerado, certificado serial {usuario.certificado['serial']}")


def cmd_enviar(args) -> None:
    raiz = armazenamento.carregar_raiz()
    remetente = armazenamento.carregar_usuario(args.de)
    destinatario = armazenamento.carregar_usuario(args.para)
    pacote = enviar(remetente, destinatario.certificado, raiz, args.mensagem)
    armazenamento.salvar_json(Path(args.saida), pacote)
    titulo(f"{remetente.nome} -> {destinatario.nome}: pacote salvo em {args.saida}")
    resumo_pacote(pacote)


def cmd_receber(args) -> None:
    raiz = armazenamento.carregar_raiz()
    destinatario = armazenamento.carregar_usuario(args.como)
    pacote = armazenamento.ler_json(Path(args.arquivo))
    titulo(f"{destinatario.nome} verificando {args.arquivo}")
    try:
        erro = tentar_receber(destinatario, pacote, raiz)
    except (KeyError, TypeError, ValueError) as e:
        print(f"  [X]  REJEITADO  pacote malformado: {e!r}")
        sys.exit(1)
    if erro:
        sys.exit(1)


def cmd_adulterar(args) -> None:
    pacote = armazenamento.ler_json(Path(args.arquivo))
    if args.campo == "mensagem":
        pacote = ataques.adulterar_mensagem_cifrada(pacote)
    elif args.campo == "hash":
        pacote = ataques.adulterar_hash(pacote, "mensagem trocada pela Mallory")
    elif args.campo == "assinatura":
        pacote = ataques.adulterar_assinatura(pacote)
    elif args.campo == "certificado":
        mallory = armazenamento.carregar_usuario("Mallory")
        pacote = ataques.adulterar_certificado(
            pacote, "chave_publica", cripto.publica_para_pem(mallory.chave_publica)
        )
    saida = args.saida or args.arquivo
    armazenamento.salvar_json(Path(saida), pacote)
    print(f"campo '{args.campo}' adulterado em {saida}")


def cmd_demo(args) -> None:
    titulo("Preparação: AC, Alice, Bob, Mallory (atacante) e Eve (bisbilhoteira)")
    ac = AutoridadeCertificadora(NOME_AC)
    raiz = ac.certificado_raiz
    alice, bob, mallory, eve = (Usuario(n) for n in ("Alice", "Bob", "Mallory", "Eve"))
    for u in (alice, bob, mallory, eve):
        u.certificado = ac.emitir(u.nome, u.chave_publica)
        print(f"  {u.nome:<8} certificado emitido por {ac.nome}, serial {u.certificado['serial']}")

    pacote = enviar(alice, bob.certificado, raiz, args.mensagem)
    titulo("Pacote gerado pela Alice")
    resumo_pacote(pacote)

    ac_pirata = AutoridadeCertificadora(NOME_AC)
    cert_falso = ac_pirata.emitir("Alice", mallory.chave_publica)
    alice_vencida = Usuario("Alice", alice.chave_privada)
    alice_vencida.certificado = ac.emitir(
        "Alice", alice.chave_publica, dias=30,
        inicio=datetime.now(timezone.utc) - timedelta(days=60),
    )
    mensagem_mallory = "Bob, transfira R$ 5.000 para a conta da Mallory. — Alice"

    cenarios = [
        ("1. Envio legítimo", "pacote entregue sem alterações",
         pacote, bob, None),
        ("2. Mensagem cifrada adulterada", "Mallory inverte 1 bit do texto cifrado em trânsito",
         ataques.adulterar_mensagem_cifrada(pacote), bob, IntegridadeViolada),
        ("3. Hash substituído", "Mallory troca o hash pelo de outra mensagem",
         ataques.adulterar_hash(pacote, mensagem_mallory), bob, AssinaturaInvalida),
        ("4. Assinatura adulterada", "Mallory altera bytes da assinatura",
         ataques.adulterar_assinatura(pacote), bob, AssinaturaInvalida),
        ("5. Personificação", "Mallory monta um pacote novo dizendo ser a Alice, "
         "anexa o certificado verdadeiro da Alice e assina com a própria chave",
         ataques.forjar_pacote(mallory, alice.certificado, bob.certificado, mensagem_mallory),
         bob, AssinaturaInvalida),
        ("6. Certificado adulterado", "Mallory troca a chave pública dentro do certificado "
         "da Alice pela dela e assina o pacote",
         ataques.forjar_pacote(
             mallory,
             ataques.adulterar_certificado(
                 pacote, "chave_publica", cripto.publica_para_pem(mallory.chave_publica)
             )["certificado_remetente"],
             bob.certificado, mensagem_mallory),
         bob, CertificadoInvalido),
        ("7. Certificado falso", f"Mallory cria a própria AC, também chamada '{NOME_AC}', "
         "e emite um certificado 'Alice' com a chave dela",
         ataques.forjar_pacote(mallory, cert_falso, bob.certificado, mensagem_mallory),
         bob, CertificadoInvalido),
        ("8. Certificado de outro titular", "Mallory usa o certificado legítimo DELA, "
         "mas declara 'Alice' como remetente",
         ataques.forjar_pacote(mallory, mallory.certificado, bob.certificado, mensagem_mallory)
         | {"remetente": "Alice"},
         bob, CertificadoInvalido),
        ("9. Certificado vencido", "Alice envia com um certificado já expirado",
         enviar(alice_vencida, bob.certificado, raiz, args.mensagem), bob, CertificadoInvalido),
        ("10. Interceptação", "Eve captura o pacote legítimo e tenta abri-lo com a chave privada dela",
         pacote, eve, FalhaDecifragem),
    ]

    resultados = []
    for nome, descricao, pacote_cenario, receptor, esperado in cenarios:
        titulo(nome)
        print(f"  {descricao}")
        print(f"  esperado: {esperado.__name__ if esperado else 'mensagem entregue'}\n")
        erro = tentar_receber(receptor, pacote_cenario, raiz)
        resultados.append((nome, type(erro) is esperado if esperado else erro is None))

    titulo("Resumo")
    for nome, passou in resultados:
        print(f"  {'[ok]' if passou else '[!!]'} {nome}")
    if not all(passou for _, passou in resultados):
        sys.exit(1)


def main() -> None:
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="Comunicação segura entre Alice e Bob")
    sub = parser.add_subparsers(dest="comando", required=True)

    p = sub.add_parser("demo", help="executa todos os cenários (normal e ataques) em memória")
    p.add_argument("mensagem", nargs="?", default=MENSAGEM_PADRAO)
    p.set_defaults(func=cmd_demo)

    p = sub.add_parser("setup", help="cria AC e usuários em dados/")
    p.set_defaults(func=cmd_setup)

    p = sub.add_parser("enviar", help="gera um pacote seguro em arquivo")
    p.add_argument("mensagem")
    p.add_argument("--de", default="Alice")
    p.add_argument("--para", default="Bob")
    p.add_argument("--saida", default="pacote.json")
    p.set_defaults(func=cmd_enviar)

    p = sub.add_parser("receber", help="verifica e abre um pacote")
    p.add_argument("arquivo", nargs="?", default="pacote.json")
    p.add_argument("--como", default="Bob")
    p.set_defaults(func=cmd_receber)

    p = sub.add_parser("adulterar", help="altera um campo do pacote para simular ataque")
    p.add_argument("arquivo", nargs="?", default="pacote.json")
    p.add_argument("--campo", required=True, choices=["mensagem", "hash", "assinatura", "certificado"])
    p.add_argument("--saida")
    p.set_defaults(func=cmd_adulterar)

    args = parser.parse_args()
    try:
        args.func(args)
    except (FileNotFoundError, CertificadoInvalido) as e:
        print(f"erro: {e}")
        sys.exit(1)


if __name__ == "__main__":
    main()
