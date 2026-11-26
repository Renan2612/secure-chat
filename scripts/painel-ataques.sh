#!/usr/bin/env bash
# Abre o painel de ataques ao vivo (apresentação) em http://127.0.0.1:9000.
# Só escuta nesta máquina. Instala as dependências do cliente de ataque na
# primeira vez (npm ci, versões exatas do lockfile). Ctrl+C encerra o painel;
# o botão "Encerrar" do painel derruba o original e limpa os usuários de ataque.
set -euo pipefail
cd "$(dirname "$0")/.."

for tool in docker node openssl; do
  command -v "$tool" >/dev/null || { echo "erro: '$tool' não encontrado" >&2; exit 2; }
done
[ -f backend/.env ] || { echo "erro: backend/.env não existe (veja o README, 'Como rodar')" >&2; exit 2; }
if ! command -v dumpcap >/dev/null || ! command -v tshark >/dev/null; then
  echo "aviso: dumpcap/tshark ausentes: o ataque 1 (escuta de rede) vai sair inconclusivo."
  echo "       instale com: sudo apt install tshark && sudo usermod -aG wireshark \$USER (e abra um terminal novo)"
elif ! dumpcap -D >/dev/null 2>&1; then
  # Já está no grupo wireshark, mas esta sessão foi aberta antes de entrar
  # nele: reabre o script com o grupo aplicado (sem reiniciar o WSL).
  if [ -z "${PAINEL_SG:-}" ] && getent group wireshark | grep -qw "$(id -un)"; then
    exec env PAINEL_SG=1 sg wireshark -c "$(printf '%q' "$0")"
  fi
  echo "aviso: sem permissão de captura: rode 'sudo usermod -aG wireshark \$USER'. O ataque 1 vai sair inconclusivo."
fi
[ -d attacks/node_modules ] || (cd attacks && npm ci --no-audit --no-fund)

exec node attacks/painel/server.js
