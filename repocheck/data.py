"""Reference data: sensitive locations, suspicious hosts, popular packages."""

import re

# ---------------------------------------------------------------- file kinds
JS_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".mts", ".cts", ".vue", ".svelte", ".astro"}
PY_EXT = {".py", ".pyw"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh", ".command", ".ps1", ".psm1", ".bat", ".cmd", ".vbs", ".vbe", ".wsf"}
OTHER_CODE_EXT = {".rb", ".php", ".go", ".rs", ".java", ".kt", ".cs", ".pl", ".lua", ".swift"}
CODE_EXT = JS_EXT | PY_EXT | SHELL_EXT | OTHER_CODE_EXT
ASSET_EXT = {".svg", ".woff", ".woff2", ".ttf", ".otf", ".eot", ".png", ".jpg", ".jpeg", ".gif",
             ".ico", ".webp", ".bmp", ".mp3", ".wav", ".mp4", ".pdf", ".txt", ".md", ".css", ".map", ".lock"}
BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".node", ".scr", ".msi", ".sys", ".bin", ".com", ".jar", ".pyc", ".pyd"}

# Paths where a finding is less likely to be executed on a normal "run the app" path.
LOW_TRUST_DIR_RE = re.compile(r"(^|/)(tests?|__tests__|spec|specs|fixtures?|__fixtures__|testdata|docs?|"
                              r"examples?|samples?|benchmarks?|e2e|cypress|__mocks__|stories|testing|docs_src|demos?|"
                              r"ci|\.github|\.circleci|\.evergreen|\.gitlab|\.buildkite|manual[ _]tests?)(/|$)|"
                              r"(^|/)(test_[^/]*|[^/]*_test)\.py$|\.(test|spec)\.[cm]?[jt]sx?$", re.I)
# Build output / vendored code: obfuscation and long lines are expected there.
BUILD_OUTPUT_RE = re.compile(r"(^|/)(dist|build|out|vendor|vendors|third[_-]?party|lib/vendor|static/js|"
                             r"public/(js|vendor|assets)|assets/vendor|\.output|compiled|static|assets|_node-chunks|chunks|prebuilds|"
                             r"_cjs|_esm|umd|labextension)(/|$)|\.min\.(js|css)$|\.bundle\.js$|"
                             r"-bundle\.js$|\.chunk\.js$|\.packed\.js$|(^|/)platforms/(android|ios|browser|electron)/", re.I)

# Files that JS tooling loads (and therefore executes) on dev/build/lint/test.
FRAMEWORK_CONFIG_RE = re.compile(
    r"(^|/)("
    r"(next|vite|vitest|tailwind|postcss|eslint|babel|jest|webpack|rollup|svelte|nuxt|astro|remix|metro|"
    r"playwright|prettier|stylelint|commitlint|lint-staged|tsup|esbuild|craco|vue|quasar|nest-cli|"
    r"karma|cypress|storybook|electron-builder|electron\.vite|uno|windi|react-router|wrangler|drizzle|"
    r"knip|turbo|nodemon|gulpfile|gruntfile|svgo|rspack|farm|umi|docusaurus|vuepress|vitepress|"
    r"panda|codegen|graphql|tamagui|expo|app)\.config|"
    r"\.eslintrc|\.babelrc|\.prettierrc|\.stylelintrc|\.mocharc|\.lintstagedrc|gatsby-(config|node|browser|ssr)|"
    r"gulpfile|gruntfile|Gruntfile|Gulpfile|eslint\.config|metro\.config|babel\.config|jest\.setup|vitest\.setup|"
    r"setupTests|instrumentation|middleware"
    r")\.(js|cjs|mjs|ts|cts|mts)$"
)

AGENT_DOC_RE = re.compile(r"(^|/)(AGENTS\.md|CLAUDE\.md|GEMINI\.md|\.cursorrules|\.windsurfrules|"
                          r"\.github/copilot-instructions\.md|\.cursor/rules/[^/]+)$", re.I)

# ------------------------------------------------- sensitive data (targets)
# Each entry: (label, regex). These are what stealers go after.
CREDENTIAL_TARGETS = [
    ("browser saved passwords", r"Login Data|Web Data|logins\.json|key4\.db|signons\.sqlite"),
    ("browser extension storage", r"Local Extension Settings|IndexedDB[\\/]+chrome-extension"),
    ("crypto wallet", r"wallet\.dat|exodus\.wallet|Electrum[\\/]+wallets|Atomic[\\/]+Local Storage|"
                      r"Ethereum[\\/]+keystore|solana[\\/]+id\.json"),
    ("SSH private key", r"\.ssh[\\/]+(id_rsa|id_ed25519|id_ecdsa|id_dsa)\b"),
    ("cloud credentials", r"\.aws[\\/]+credentials|\.config[\\/]+gcloud|\.azure[\\/]+(accessTokens|msal_token_cache)|"
                          r"\.kube[\\/]+config|\.docker[\\/]+config\.json"),
    ("package registry tokens", r"\.git-credentials|gh[\\/]+hosts\.yml|\.pypirc"),
    ("OS keychain", r"login\.keychain|find-generic-password|dump-keychain|CryptUnprotectData|"
                    r"win32crypt|Windows Credentials|Credential Manager"),
    ("AI tool credentials", r"\.claude[\\/]+\.credentials|\.claude\.json|\.codex[\\/]+auth\.json|"
                            r"\.config[\\/]+github-copilot|\.cursor[\\/]+mcp\.json|"
                            r"Cursor[\\/]+User[\\/]+globalStorage"),
    ("messenger sessions", r"Telegram Desktop[\\/]+tdata|discord[\\/]+Local Storage|Signal[\\/]+config\.json"),
    ("shell history", r"\.bash_history|\.zsh_history|ConsoleHost_history"),
]
CREDENTIAL_RES = [(label, re.compile(rx)) for label, rx in CREDENTIAL_TARGETS]
# Targets with essentially no legitimate reason to appear in an ordinary app.
HIGH_VALUE_CREDS = {"browser saved passwords", "browser extension storage", "crypto wallet", "OS keychain",
                    "messenger sessions", "browser encryption key (Local State)"}

# Chromium extension IDs of popular crypto wallets.
WALLET_EXTENSION_IDS = {
    "nkbihfbeogaeaoehlefnkodbefgpgknn": "MetaMask",
    "bfnaelmomeimhlpmgjnjophhpkkoljpa": "Phantom",
    "hnfanknocfeofbddgcijnmhnfnkdnaad": "Coinbase Wallet",
    "ibnejdfjmmkpcnlpebklmnkoeoihofec": "TronLink",
    "fhbohimaelbohpjbbldcngcnapndodjp": "Binance Wallet",
    "egjidjbpglichdcondbcbdnbeeppgdph": "Trust Wallet",
    "acmacodkjbdgmoleebolmdjonilkdbch": "Rabby",
    "dmkamcknogkgcdfhhbddcghachkejeap": "Keplr",
    "aholpfdialjgjfhomihkjbmgjidlcdno": "Exodus Web3",
    "ejbalbakoplchlghecdalmeeeajnimhm": "MetaMask (Edge)",
}
WALLET_ID_RE = re.compile("|".join(WALLET_EXTENSION_IDS))

# Browser profile directories: weak on their own (puppeteer configs reference them).
BROWSER_DIR_RE = re.compile(r"Google[\\/ ]+Chrome[\\/]+User Data|BraveSoftware|Microsoft[\\/]+Edge[\\/]+User Data|"
                            r"Opera Software|Chromium[\\/]+User Data|Vivaldi[\\/]+User Data|Yandex[\\/]+YandexBrowser|"
                            r"Mozilla[\\/]+Firefox[\\/]+Profiles|Library[\\/]+Application Support[\\/]+Google[\\/]+Chrome")
LOCAL_STATE_RE = re.compile(r"Local State")

# ------------------------------------------------------------ hosts
# Places stolen data is commonly sent to.
EXFIL_HOST_RE = re.compile(
    r"discord(?:app)?\.com/api/webhooks/|api\.telegram\.org/bot|webhook\.site|\.pipedream\.net|requestbin\.(?:com|net|io)|"
    r"\.ngrok(?:-free)?\.(?:io|app|dev)|\.oast\.(?:fun|me|pro|live|site|online)|interact\.sh|burpcollaborator\.net|"
    r"\.trycloudflare\.com|hookbin\.com|beeceptor\.com|"
    # out-of-band "catcher" services used to confirm a payload ran (dependency-confusion recon)
    r"oastify\.com|burpcollaborator\.(?:net|com)|interactsh|canarytokens\.(?:com|org)|dnslog\.(?:cn|link|pw)|"
    r"ceye\.io|requestrepo\.com|requestcatcher\.com|webhook\.cool|\.loca\.lt\b|serveo\.net|localtunnel\.me", re.I)
# Machine identity sources: what dependency-confusion / recon packages collect and send home at install time.
RECON_SOURCES = [
    ("hostname", re.compile(r"\bos\s*\.\s*hostname\s*\(|socket\s*\.\s*gethostname\s*\(|platform\s*\.\s*node\s*\(|"
                            r"\bgethostname\s*\(|os\s*\.\s*uname\s*\(\s*\)\s*(?:\.\s*nodename|\[\s*1\s*\])|\$env:COMPUTERNAME|%COMPUTERNAME%")),
    ("username", re.compile(r"\bos\s*\.\s*userInfo\s*\(|getpass\s*\.\s*getuser\s*\(|os\s*\.\s*getlogin\s*\(|\bwhoami\b|"
                            r"process\.env\.USER(?:NAME)?\b|environ(?:\.get\s*\(|\[)\s*[\"']USER(?:NAME)?[\"']|\$env:USERNAME")),
    ("network interfaces", re.compile(r"networkInterfaces\s*\(|\bifconfig\b|\bipconfig\b|\bget_?mac\b|uuid\s*\.\s*getnode\s*\(|"
                                      r"\bnetifaces\b")),
]
# Places loaders commonly fetch payloads from (legitimate services, abused).
PAYLOAD_HOST_RE = re.compile(
    r"jsonkeeper\.com|jsonbin\.io|api\.npoint\.io|npoint\.io|pastebin\.com/raw|paste\.ee|rentry\.co|hastebin|"
    r"gist\.githubusercontent\.com|\.glitch\.me|ipfs\.io/ipfs|transfer\.sh|file\.io|drive\.google\.com/uc|"
    r"dl\.dropboxusercontent\.com|bsc-dataseed|api\.trongrid\.io|polygon-rpc\.com|aptoslabs\.com|"
    r"cdn\.discordapp\.com/attachments|bit\.ly/|tinyurl\.com/|is\.gd/|cutt\.ly/", re.I)
IP_LITERAL_RE = re.compile(r"['\"`](\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})['\"`:]")
SH_IP_RE = re.compile(r"(?:https?://|@|\s)(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\b")
RAW_IP_URL_RE = re.compile(r"https?://(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?::\d+)?")


# Public resolvers that connectivity checks hard-code; not attacker infrastructure.
WELL_KNOWN_IPS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112", "208.67.222.222",
                  "208.67.220.220", "4.2.2.1", "4.2.2.2"}


def public_ips(text: str, pattern) -> str | None:
    """First public, non-resolver IPv4 matched by `pattern` (four groups), else None."""
    for m in pattern.finditer(text):
        q = tuple(int(x) for x in m.groups())
        ip = ".".join(map(str, q))
        if max(q) <= 255 and is_public_ip(*q) and ip not in WELL_KNOWN_IPS:
            return ip
    return None


def is_public_ip(a: int, b: int, c: int, d: int) -> bool:
    if a in (0, 10, 127) or a >= 224:
        return False
    if (a, b, c, d) == (1, 2, 3, 4):
        return False  # the classic placeholder address in docs and tests
    if a == 169 and b == 254:
        return False
    if a == 172 and 16 <= b <= 31:
        return False
    if a == 192 and b == 168:
        return False
    if a == 100 and 64 <= b <= 127:
        return False
    return True


# Regexes *for* other services' secret formats: a sign of code hunting for keys.
KEY_HUNT_RE = re.compile(
    r"(sk-ant-|sk-proj-|sk-|ghp_|gho_|ghu_|ghs_|github_pat_|AKIA|ASIA|xox[bapsr]-|AIza|glpat-|npm_|hf_|"
    r"-----BEGIN (?:RSA |OPENSSH |EC )?PRIVATE KEY)(?:\[|\\w|\\d|\(\?|\{\d|\.\*|\.\+|-----)")

# ---------------------------------------------------- package registries
LEGIT_NPM_HOSTS = {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmmirror.com",
                   "npm.pkg.github.com", "registry.npmjs.com"}

POPULAR_NPM = """
react react-dom next vue nuxt svelte @sveltejs/kit angular @angular/core preact solid-js astro vite webpack
rollup esbuild parcel typescript ts-node tsx babel-loader @babel/core @babel/preset-env eslint prettier jest
vitest mocha chai sinon cypress playwright @playwright/test puppeteer express koa fastify hapi nest @nestjs/core
axios node-fetch got superagent request undici lodash underscore ramda moment dayjs date-fns luxon uuid nanoid
chalk colors kleur picocolors commander yargs minimist inquirer prompts ora debug winston pino morgan dotenv
cross-env nodemon concurrently rimraf mkdirp glob fast-glob chokidar fs-extra semver body-parser cors helmet
cookie-parser jsonwebtoken bcrypt bcryptjs passport mongoose mongodb mysql mysql2 pg sequelize typeorm prisma
@prisma/client knex redis ioredis socket.io socket.io-client ws graphql apollo-server @apollo/client
tailwindcss postcss autoprefixer sass less styled-components @emotion/react @emotion/styled
@mui/material antd bootstrap jquery classnames clsx zod yup joi ajv immer redux react-redux @reduxjs/toolkit
zustand mobx jotai recoil swr @tanstack/react-query react-router react-router-dom framer-motion three d3
chart.js recharts sharp multer formidable nodemailer stripe openai @anthropic-ai/sdk firebase
firebase-admin @supabase/supabase-js aws-sdk @aws-sdk/client-s3 googleapis ethers web3 viem wagmi
husky lint-staged @types/node @types/react @types/express core-js regenerator-runtime tslib rxjs
qs ms ws cookie mime mime-types path-to-regexp serve-static send finalhandler debug iconv-lite
handlebars ejs pug marked markdown-it highlight.js prismjs cheerio jsdom xml2js csv-parse papaparse
compression http-proxy-middleware express-session connect-redis bull bullmq agenda cron node-cron
sqlite3 better-sqlite3 electron electron-builder react-native expo storybook @storybook/react
lucide-react react-icons @heroicons/react @radix-ui/react-dialog tailwind-merge class-variance-authority
react-hook-form formik i18next react-i18next next-auth @auth/core shadcn-ui eslint-config-next
@typescript-eslint/parser @typescript-eslint/eslint-plugin eslint-plugin-react eslint-plugin-react-hooks
vue-router pinia vuex nuxt3 @vitejs/plugin-react @vitejs/plugin-vue terser uglify-js source-map
""".split()

POPULAR_PYPI = """
requests urllib3 certifi idna charset-normalizer numpy pandas scipy matplotlib seaborn scikit-learn
torch tensorflow keras transformers tokenizers datasets accelerate openai anthropic langchain
langchain-core langchain-openai llama-index tiktoken pydantic fastapi uvicorn starlette flask django
djangorestframework celery redis sqlalchemy alembic psycopg2 psycopg2-binary pymysql pymongo boto3
botocore awscli google-cloud-storage google-api-python-client pytest pytest-cov tox black flake8 pylint
mypy isort ruff setuptools wheel pip virtualenv poetry click typer rich tqdm colorama python-dotenv
pyyaml toml tomli jinja2 markupsafe werkzeug itsdangerous gunicorn httpx aiohttp beautifulsoup4 lxml
selenium playwright scrapy pillow opencv-python jsonschema attrs six python-dateutil pytz arrow
cryptography pyjwt bcrypt paramiko fabric docker kubernetes protobuf grpcio websockets
discord.py python-telegram-bot tweepy streamlit gradio jupyter notebook ipython ipykernel
nltk spacy gensim xgboost lightgbm catboost statsmodels sympy networkx plotly dash bokeh
""".split()

# Interpreters that, if pointed at a non-code file, mean "this asset is really code".
INTERPRETERS = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "python", "python3", "py", "pythonw",
                "bash", "sh", "zsh", "pwsh", "powershell", "cscript", "wscript", "mshta", "perl", "ruby", "php"}


# Official installers that are commonly piped to a shell (rustup, uv, nvm...). Not attacker infrastructure.
KNOWN_INSTALLER_HOSTS = re.compile(
    r"https?://(?:sh\.rustup\.rs|astral\.sh|get\.docker\.com|deno\.land|bun\.sh|dlang\.org|"
    r"install\.python-poetry\.org|get\.pnpm\.io|pyenv\.run|get\.rvm\.io|ollama\.com|"
    r"sdk\.cloud\.google\.com|nixos\.org|install\.determinate\.systems|get\.helm\.sh|cli\.github\.com)[/\s\"']|"
    r"https?://raw\.githubusercontent\.com/(?:nvm-sh|creationix|Homebrew)/", re.I)
# Native libraries and launchers that legitimately ship inside packages.
NATIVE_LIB_EXT = {".dll", ".so", ".dylib", ".node", ".pyd", ".bin", ".jar"}
KNOWN_LAUNCHER_RE = re.compile(r"(^|/)(setuptools|distlib)/(cli|gui|t|w)(-?(32|64|arm|arm64|64-arm))?\.exe$")
