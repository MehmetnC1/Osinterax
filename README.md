# Osinterax

Kişi odaklı, deterministik OSINT tarama ajanı. Tek bir kullanıcı adı, e-posta, telefon veya domain ile başlar; bulduğu yeni kimlikleri zincirleyerek uçtan uca pivot taraması yapar ve Türkçe rapor üretir.

## Özellikler

- `username`, `email`, `phone`, `domain` ve `name` taraması
- BFS tabanlı pivot motoru (e-posta/telefon/domain/kullanıcı adı zincirleme)
- Kayıt, sızıntı, DNS/RDAP/crt.sh ve arama motoru kolektörleri
- Dork önerileri ve kaynak/güven takibi
- CLI, LLM ajan modu ve FastAPI HTTP API
- Eksik API anahtarı veya aracı otomatik atlar; çökmez

## Kurulum

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
cp .env.example .env
```

`.env` içine yalnızca kullanmak istediğiniz servislerin anahtarlarını girin. Anahtar yoksa ilgili kolektör sessizce atlanır.

Opsiyonel araçlar:

```bash
pipx install user-scanner          # e-posta kayıt taraması
./scripts/gophoner_install.sh      # telefon kayıt taraması
./scripts/searxng_up.sh            # yerel SearXNG
./scripts/ollama_up.sh             # LLM ajan için Ollama
ollama pull qwen2.5-coder:7b
```

## Kullanım

```bash
./osinterax username octocat
./osinterax email test@example.com
./osinterax phone +905551112233
./osinterax domain example.com
./osinterax pivot username octocat --depth 2 --max-nodes 10
./osinterax agent
```

Pivot seçenekleri: `--depth`, `--max-nodes`, `--max-seconds`, `--json`, `--save`.

## API

```bash
uvicorn app:app --reload
```

- `POST /analyze/` — tek kimlik taraması
- `POST /pivot/` — pivot taraması
- `GET /health` — durum kontrolü

## Yapılandırma

Tüm ayarlar `.env` üzerinden yönetilir. Öne çıkanlar:

- `SEARXNG_URL`, `OLLAMA_HOST`, `PLANNER_MODEL`
- `PIVOT_MAX_DEPTH`, `PIVOT_MAX_NODES`, `PIVOT_MAX_SECONDS`
- `DOMAIN_DNS_TIMEOUT`, `DOMAIN_RDAP_TIMEOUT`, `ENABLE_CRTSH`
- `OSINT_PROXY`, `OSINT_CACHE`, `OSINT_DEFAULT_REGION`

Tam liste için `.env.example` dosyasına bakın.

## Yasal Uyarı

Bu araç yalnızca izin verilen hedeflerde, eğitim ve güvenlik araştırması amacıyla kullanılmalıdır. Kullanım sorumluluğu kullanıcıya aittir.
