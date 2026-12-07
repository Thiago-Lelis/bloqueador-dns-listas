"""Roda no GitHub Actions toda semana: baixa as listas publicas, gera
saida/lista.bin (formato da placa) e saida/lista.json (data e resumo).
Nao usa nada pessoal: liberados/bloqueados da casa ficam so na placa."""
import json
import os
import sys

import nucleo

MINIMO = 50_000   # se vier menos que isso, algo deu errado: nao publica


def main():
    saida = sys.argv[1] if len(sys.argv) > 1 else "saida"
    with open("fontes.json", encoding="utf-8") as f:
        fontes = json.load(f)
    conteudo, resumo = nucleo.montar_lista(fontes)
    if resumo["gravados"] < MINIMO:
        print(f"ERRO: so {resumo['gravados']} dominios; lista nao publicada")
        return 1
    os.makedirs(saida, exist_ok=True)
    with open(os.path.join(saida, "lista.bin"), "wb") as f:
        f.write(conteudo)
    with open(os.path.join(saida, "lista.json"), "w", encoding="utf-8") as f:
        json.dump(resumo, f, ensure_ascii=False, indent=2)
    print(json.dumps(resumo, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
