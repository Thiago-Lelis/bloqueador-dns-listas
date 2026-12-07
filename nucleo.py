"""Nucleo do Bloqueador DNS: configuracao, download das listas, geracao do
arquivo de hashes e envio para a placa. Usado pelo painel, pelo simulador e
pela atualizacao automatica. So usa a biblioteca padrao do Python."""
import json
import os
import re
import secrets
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib

PASTA = os.path.dirname(os.path.abspath(__file__))
DADOS = os.path.join(PASTA, "dados")
CACHE = os.path.join(DADOS, "cache")
ARQ_CONFIG = os.path.join(DADOS, "config.json")
ARQ_LISTA = os.path.join(DADOS, "lista.bin")
ARQ_RESUMO = os.path.join(DADOS, "lista_resumo.json")
ARQ_LOG = os.path.join(DADOS, "atualizacao.log")

TAM_CAB = 32
TAM_ENT = 5
TAM_PARTICAO = 0x270000
TAM_EXTRAS = 0x10000          # ultimos 64 KB: liberados/bloqueados pessoais
CAPACIDADE = (TAM_PARTICAO - TAM_EXTRAS - TAM_CAB) // TAM_ENT
MAX_EXTRA = 1000
ARQ_EXTRAS = os.path.join(DADOS, "extras.bin")

FONTES_PADRAO = [
    {"nome": "StevenBlack (anuncios + malware)", "ativa": True,
     "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"},
    {"nome": "HaGeZi Pro (recomendada: 100% no adblock.turtlecute.org)", "ativa": True,
     "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/pro-onlydomains.txt"},
    {"nome": "HaGeZi Multi Normal (mais leve)", "ativa": False,
     "url": "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt"},
    {"nome": "OISD Small", "ativa": False,
     "url": "https://small.oisd.nl/domainswild2"},
]

CONFIG_PADRAO = {
    "placa_ip": "192.168.5.2",
    "token": "",
    "origem": "pc",          # "pc" ou "github"
    "url_github": "",        # https://raw.githubusercontent.com/<usuario>/<repo>/listas/lista.bin
    "fontes": FONTES_PADRAO,
    "permitidos": [],
    "bloqueados": [],
}


# ---------------------------------------------------------------- config
def carregar_config():
    os.makedirs(DADOS, exist_ok=True)
    cfg = json.loads(json.dumps(CONFIG_PADRAO))
    if os.path.exists(ARQ_CONFIG):
        with open(ARQ_CONFIG, encoding="utf-8") as f:
            cfg.update(json.load(f))
    if not cfg.get("token"):
        cfg["token"] = secrets.token_hex(16)
        salvar_config(cfg)
    return cfg


def salvar_config(cfg):
    os.makedirs(DADOS, exist_ok=True)
    tmp = ARQ_CONFIG + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
    os.replace(tmp, ARQ_CONFIG)


def registrar_log(msg):
    os.makedirs(DADOS, exist_ok=True)
    linha = time.strftime("%Y-%m-%d %H:%M:%S ") + msg
    with open(ARQ_LOG, "a", encoding="utf-8") as f:
        f.write(linha + "\n")
    return linha


# ----------------------------------------------------------------- hash
def hash40(nome: str) -> int:
    h = 0xCBF29CE484222325
    for b in nome.encode("utf-8", "ignore"):
        h ^= b
        h = (h * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h >> 24


# -------------------------------------------------------------- dominios
_VALIDO = re.compile(r"^[a-z0-9_]([a-z0-9_-]{0,62})(\.[a-z0-9_]([a-z0-9_-]{0,62}))+$")
_IGNORAR = {"localhost", "localhost.localdomain", "local", "broadcasthost",
            "ip6-localhost", "ip6-loopback", "0.0.0.0"}


def normalizar(d: str):
    d = d.strip().lower().rstrip(".")
    if d.startswith("*."):
        d = d[2:]
    if d.startswith("."):
        d = d[1:]
    if not d or d in _IGNORAR or len(d) > 253:
        return None
    if not _VALIDO.match(d):
        return None
    if re.fullmatch(r"[0-9.]+", d):  # endereco IP
        return None
    return d


def ler_lista(texto: str):
    """Aceita formato hosts ('0.0.0.0 dominio'), lista simples e adblock ('||dominio^')."""
    saida = set()
    for linha in texto.splitlines():
        linha = linha.split("#", 1)[0].strip()
        if not linha or linha.startswith("!") or linha.startswith("["):
            continue
        if linha.startswith("||"):
            if not linha.endswith("^"):
                continue  # regras adblock com caminho/opcoes nao servem para DNS
            d = normalizar(linha[2:-1])
            if d:
                saida.add(d)
            continue
        partes = linha.split()
        if len(partes) >= 2 and re.fullmatch(r"[0-9a-f.:]+", partes[0]):
            for p in partes[1:]:
                d = normalizar(p)
                if d:
                    saida.add(d)
        elif len(partes) == 1:
            d = normalizar(partes[0])
            if d:
                saida.add(d)
    return saida


def baixar(url, timeout=60):
    req = urllib.request.Request(url, headers={"User-Agent": "BloqueadorDNS/1.0"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def arquivo_cache(url):
    return os.path.join(CACHE, "%08x.txt" % (zlib.crc32(url.encode()) & 0xFFFFFFFF))


def obter_fonte(url, avisar=print):
    """Baixa a lista; se falhar, usa a ultima copia salva."""
    os.makedirs(CACHE, exist_ok=True)
    arq = arquivo_cache(url)
    try:
        texto = baixar(url)
        with open(arq, "w", encoding="utf-8") as f:
            f.write(texto)
        return texto, "baixada"
    except Exception as e:  # noqa: BLE001
        if os.path.exists(arq):
            avisar(f"falha ao baixar {url} ({e}); usando copia salva")
            with open(arq, encoding="utf-8") as f:
                return f.read(), "copia salva"
        raise RuntimeError(f"nao consegui baixar {url}: {e}") from e


# ---------------------------------------------------------------- geracao
def _pais(d):
    p = d.split(".")
    for i in range(1, len(p) - 1):
        yield ".".join(p[i:])


def remover_redundantes(bloq: set, perm: set):
    """Tira 'a.b.com' se 'b.com' ja esta bloqueado (a placa ja verifica os pais),
    a nao ser que exista um permitido no meio do caminho."""
    saida = []
    for d in bloq:
        redundante = False
        for pai in _pais(d):
            if pai in perm:
                break
            if pai in bloq:
                redundante = True
                break
        if not redundante:
            saida.append(d)
    return saida



def _montar(magic: bytes, bloq, perm, data=None):
    """Monta um arquivo no formato da placa (cabecalho + hashes ordenados)."""
    hb = sorted({hash40(d) for d in bloq})
    hp = sorted({hash40(d) for d in perm})
    corpo = b"".join(h.to_bytes(5, "big") for h in hb) + b"".join(h.to_bytes(5, "big") for h in hp)
    crc = zlib.crc32(corpo) & 0xFFFFFFFF
    data = int(time.time()) if data is None else data
    cab = struct.pack("<4sHHIIII8x", magic, 1, 0, len(hb), len(hp), crc, data)
    return cab + corpo, len(hb), len(hp), crc, data


def _gravar(caminho, conteudo):
    os.makedirs(os.path.dirname(caminho), exist_ok=True)
    tmp = caminho + ".tmp"
    with open(tmp, "wb") as f:
        f.write(conteudo)
    os.replace(tmp, caminho)


def montar_lista(fontes_cfg, avisar=print):
    """Baixa as fontes ativas e devolve (bytes do arquivo, resumo). So usa listas
    publicas: os liberados/bloqueados pessoais vao separados (extras)."""
    inicio = time.time()
    total = set()
    fontes = []
    for f in fontes_cfg:
        if not f.get("ativa"):
            continue
        texto, origem = obter_fonte(f["url"], avisar)
        dominios = ler_lista(texto)
        fontes.append({"nome": f["nome"], "dominios": len(dominios), "origem": origem})
        total |= dominios
    finais = remover_redundantes(total, set())
    if len(finais) > CAPACIDADE:
        raise RuntimeError(
            f"a lista tem {len(finais):,} dominios e a placa aceita {CAPACIDADE:,}. "
            "Desative uma das fontes.".replace(",", "."))
    conteudo, nb, _, crc, data = _montar(b"DNSB", finais, [])
    resumo = {
        "data": data,
        "fontes": fontes,
        "unicos": len(total),
        "gravados": nb,
        "bytes": len(conteudo),
        "crc": crc,
        "capacidade": CAPACIDADE,
        "segundos": round(time.time() - inicio, 1),
    }
    return conteudo, resumo


def gerar_lista(cfg, avisar=print):
    conteudo, resumo = montar_lista(cfg["fontes"], avisar)
    _gravar(ARQ_LISTA, conteudo)
    gerar_extras(cfg)
    resumo["permitidos"] = len(cfg.get("permitidos", []))
    resumo["extras"] = len(cfg.get("bloqueados", []))
    with open(ARQ_RESUMO, "w", encoding="utf-8") as f:
        json.dump(resumo, f, ensure_ascii=False, indent=2)
    return resumo


def pessoais(cfg):
    perm = {d for d in (normalizar(x) for x in cfg.get("permitidos", [])) if d}
    bloq = {d for d in (normalizar(x) for x in cfg.get("bloqueados", [])) if d} - perm
    return bloq, perm


def gerar_extras(cfg):
    bloq, perm = pessoais(cfg)
    if len(bloq) > MAX_EXTRA or len(perm) > MAX_EXTRA:
        raise RuntimeError(f"no maximo {MAX_EXTRA} liberados e {MAX_EXTRA} bloqueados pessoais")
    conteudo, nb, np_, _, _ = _montar(b"DNSX", bloq, perm)
    _gravar(ARQ_EXTRAS, conteudo)
    return {"bloqueados": nb, "permitidos": np_}


def resumo_atual():
    if os.path.exists(ARQ_RESUMO):
        with open(ARQ_RESUMO, encoding="utf-8") as f:
            return json.load(f)
    return None


# ---------------------------------------------------------- leitura do .bin
def ler_arquivo(caminho, magic=b"DNSB"):
    with open(caminho, "rb") as f:
        dados = f.read()
    m, ver, _, nb, np_, crc, data = struct.unpack("<4sHHIIII", dados[:24])
    if m != magic or ver != 1:
        raise ValueError("arquivo nao e uma lista")
    corpo = dados[TAM_CAB:]
    if len(corpo) != (nb + np_) * TAM_ENT:
        raise ValueError("tamanho nao confere")
    if zlib.crc32(corpo) & 0xFFFFFFFF != crc:
        raise ValueError("CRC nao confere")
    ler = lambda i: int.from_bytes(corpo[i * 5:i * 5 + 5], "big")  # noqa: E731
    bloq = [ler(i) for i in range(nb)]
    perm = [ler(nb + i) for i in range(np_)]
    if any(bloq[i] >= bloq[i + 1] for i in range(len(bloq) - 1)):
        raise ValueError("lista fora de ordem")
    return bloq, perm, data


class Lista:
    """Decide igual a placa: lista principal + extras pessoais (usado pelo simulador)."""

    def __init__(self, caminho=ARQ_LISTA, caminho_extras=ARQ_EXTRAS):
        bloq, perm, self.data = ler_arquivo(caminho)
        self.bloq = bloq
        self.bloq_set, self.perm = set(bloq), set(perm)
        self.xbloq, self.xperm = set(), set()
        if caminho_extras and os.path.exists(caminho_extras):
            xb, xp, _ = ler_arquivo(caminho_extras, b"DNSX")
            self.xbloq, self.xperm = set(xb), set(xp)

    def bloqueado(self, nome: str) -> bool:
        p = nome.lower().rstrip(".")
        while "." in p:
            h = hash40(p)
            if h in self.xperm or h in self.perm:
                return False
            if h in self.xbloq or h in self.bloq_set:
                return True
            p = p.split(".", 1)[1]
        return False


# ----------------------------------------------------------------- placa
def _req_placa(cfg, caminho, dados=None, cabecalhos=None, timeout=10, metodo=None):
    url = f"http://{cfg['placa_ip']}{caminho}"
    h = {"X-Token": cfg["token"]}
    if cabecalhos:
        h.update(cabecalhos)
    req = urllib.request.Request(url, data=dados, headers=h, method=metodo)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode()).get("erro", str(e))
        except Exception:  # noqa: BLE001
            msg = str(e)
        raise RuntimeError(msg) from e
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        motivo = str(getattr(e, "reason", "") or e) or "tempo esgotado"
        raise RuntimeError(f"a placa nao responde em {cfg['placa_ip']} ({motivo})") from e


def status_placa(cfg):
    return _req_placa(cfg, "/api/status", timeout=4)


def log_placa(cfg, desde=0):
    return _req_placa(cfg, f"/api/log?desde={int(desde)}", timeout=4)


def _enviar_arquivo(cfg, rota, caminho):
    with open(caminho, "rb") as f:
        conteudo = f.read()
    limite = "----bloqueador" + secrets.token_hex(8)
    corpo = (
        f"--{limite}\r\nContent-Disposition: form-data; name=\"arquivo\"; filename=\"arquivo.bin\"\r\n"
        "Content-Type: application/octet-stream\r\n\r\n"
    ).encode() + conteudo + f"\r\n--{limite}--\r\n".encode()
    return _req_placa(cfg, rota, dados=corpo, timeout=120, metodo="POST",
                      cabecalhos={"Content-Type": f"multipart/form-data; boundary={limite}"})


def enviar_lista(cfg, caminho=ARQ_LISTA):
    return _enviar_arquivo(cfg, "/api/lista", caminho)


def enviar_extras(cfg):
    gerar_extras(cfg)
    return _enviar_arquivo(cfg, "/api/extras", ARQ_EXTRAS)


def _form(d):
    return urllib.parse.urlencode(d).encode()


def configurar_url_placa(cfg, url):
    return _req_placa(cfg, "/api/url", dados=_form({"url": url}), metodo="POST",
                      cabecalhos={"Content-Type": "application/x-www-form-urlencoded"})


def pedir_atualizacao(cfg, forcar=False):
    return _req_placa(cfg, "/api/atualizar", dados=_form({"forcar": "1" if forcar else "0"}), metodo="POST",
                      cabecalhos={"Content-Type": "application/x-www-form-urlencoded"})


def info_github(url_bin, timeout=15):
    """Le o lista.json publicado ao lado do lista.bin."""
    url = url_bin[:-4] + ".json" if url_bin.endswith(".bin") else url_bin
    return json.loads(baixar(url, timeout))
