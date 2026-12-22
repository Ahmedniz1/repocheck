"""Held-out legitimate packages: never used to tune rules.

The main benign set (repocheck.data.POPULAR_NPM / POPULAR_PYPI) was used to cut false alarms, so
its false-alarm rate is optimistic. This list is only for measuring. Do not tune on it: once a
rule is changed because of a package here, move that package to the main set and add a new one.

Names already in the main set are dropped automatically; names that no longer exist are skipped.
"""

HOLDOUT_NPM = [
    # web frameworks, servers, middleware
    "koa", "hapi", "@hapi/hapi", "restify", "polka", "h3", "hono", "elysia", "micro", "connect",
    "body-parser", "cookie-parser", "express-session", "cors", "helmet", "morgan", "compression",
    "multer", "busboy", "formidable", "http-proxy", "serve-static", "serve", "http-server",
    "@nestjs/core", "@nestjs/common", "socket.io", "ws", "uWebSockets.js", "graphql", "apollo-server",
    "@apollo/server", "graphql-yoga", "type-graphql", "trpc", "@trpc/server",
    # frontend
    "vue", "nuxt", "svelte", "@sveltejs/kit", "solid-js", "preact", "lit", "alpinejs", "htmx.org",
    "@remix-run/node", "astro", "gatsby", "@angular/core", "ember-source", "mithril", "inferno",
    "react-router-dom", "@tanstack/react-query", "zustand", "jotai", "recoil", "mobx", "redux",
    "@reduxjs/toolkit", "immer", "styled-components", "@emotion/react", "tailwindcss", "postcss",
    "autoprefixer", "sass", "less", "stylus", "framer-motion", "three", "d3", "chart.js", "echarts",
    "leaflet", "mapbox-gl", "react-hook-form", "formik", "yup", "zod", "joi", "ajv", "superstruct",
    "@mui/material", "antd", "@chakra-ui/react", "bootstrap", "bulma", "@headlessui/react",
    "@radix-ui/react-dialog", "react-select", "swiper", "slick-carousel", "quill", "@tiptap/core",
    "prosemirror-view", "codemirror", "monaco-editor", "marked", "markdown-it", "remark", "rehype",
    "highlight.js", "prismjs", "shiki", "katex", "mathjs", "dompurify", "sanitize-html", "xss",
    # build tooling
    "rollup", "parcel", "@parcel/core", "turbo", "lerna", "nx", "tsup", "unbuild", "@swc/core",
    "babel-loader", "@babel/core", "@babel/preset-env", "terser", "uglify-js", "cssnano",
    "css-loader", "style-loader", "html-webpack-plugin", "mini-css-extract-plugin", "copy-webpack-plugin",
    "webpack-dev-server", "vite-plugin-pwa", "@vitejs/plugin-vue", "browserify", "gulp", "grunt",
    "npm-run-all", "concurrently", "cross-env", "dotenv-cli", "rimraf", "del", "cpy", "fs-extra",
    "chokidar", "nodemon", "pm2", "forever", "tsx", "ts-node", "esno", "@biomejs/biome", "oxlint",
    "prettier", "eslint-plugin-react", "eslint-config-prettier", "stylelint", "husky", "lint-staged",
    "commitizen", "@commitlint/cli", "semantic-release", "standard-version", "changesets",
    "@changesets/cli", "patch-package", "np", "release-it",
    # testing
    "mocha", "chai", "sinon", "ava", "tap", "uvu", "vitest", "@playwright/test", "puppeteer",
    "selenium-webdriver", "webdriverio", "nightwatch", "testcafe", "supertest", "nock", "msw",
    "@testing-library/react", "@testing-library/jest-dom", "enzyme", "karma", "jasmine", "c8", "nyc",
    "istanbul-lib-coverage", "storybook", "@storybook/react",
    # data, db, cloud
    "pg", "mysql2", "mysql", "sqlite3", "better-sqlite3", "mongodb", "redis", "ioredis", "knex",
    "sequelize", "typeorm", "@prisma/client", "prisma", "drizzle-orm", "objection", "bookshelf",
    "kafkajs", "amqplib", "bullmq", "bull", "aws-sdk", "@aws-sdk/client-s3", "@google-cloud/storage",
    "firebase", "firebase-admin", "@azure/storage-blob", "@supabase/supabase-js", "stripe", "twilio",
    "@sendgrid/mail", "nodemailer", "@slack/web-api", "discord.js", "telegraf", "openai",
    "@anthropic-ai/sdk", "langchain", "@langchain/core", "ai",
    # utilities
    "lodash-es", "underscore", "rxjs", "date-fns", "dayjs", "luxon", "moment-timezone", "uuid",
    "nanoid", "shortid", "chalk", "kleur", "picocolors", "ora", "listr2", "inquirer", "prompts",
    "enquirer", "commander", "cac", "meow", "minimist", "arg", "debug", "winston", "pino", "bunyan",
    "loglevel", "dotenv", "config", "convict", "cosmiconfig", "rc", "ini", "yaml", "js-yaml", "toml",
    "csv-parse", "papaparse", "xlsx", "exceljs", "pdfkit", "pdf-lib", "jspdf", "sharp", "jimp",
    "canvas", "qrcode", "bcrypt", "bcryptjs", "jsonwebtoken", "jose", "passport", "passport-jwt",
    "next-auth", "argon2", "crypto-js", "node-forge", "tweetnacl", "ethers", "web3", "viem",
    "semver", "glob", "fast-glob", "globby", "minimatch", "micromatch", "picomatch", "execa", "shelljs",
    "zx", "cheerio", "jsdom", "node-html-parser", "xml2js", "fast-xml-parser", "iconv-lite",
    "node-cron", "cron", "agenda", "p-limit", "p-queue", "async", "bluebird", "eventemitter3",
    "mitt", "immutable", "ramda", "fp-ts", "effect", "class-validator", "class-transformer",
    "reflect-metadata", "inversify", "tsyringe", "electron", "electron-builder", "@electron/rebuild",
    "node-gyp", "node-addon-api", "prebuild-install", "bindings", "esbuild-wasm", "@swc/wasm",
]

HOLDOUT_PYPI = [
    # web
    "flask", "fastapi", "starlette", "uvicorn", "hypercorn", "sanic", "tornado", "aiohttp", "bottle",
    "falcon", "pyramid", "quart", "litestar", "django-rest-framework", "djangorestframework",
    "django-cors-headers", "django-filter", "django-environ", "channels", "daphne", "waitress",
    "flask-sqlalchemy", "flask-login", "flask-cors", "flask-wtf", "wtforms", "jinja2", "mako",
    "itsdangerous", "werkzeug", "httpx", "requests-oauthlib", "oauthlib", "authlib", "pyjwt",
    "python-jose", "passlib", "bcrypt", "argon2-cffi", "cryptography", "pynacl", "paramiko",
    # data / science
    "numpy", "pandas", "polars", "pyarrow", "scipy", "scikit-learn", "statsmodels", "xgboost",
    "lightgbm", "matplotlib", "seaborn", "plotly", "altair", "bokeh", "dash", "streamlit", "panel",
    "networkx", "sympy", "numba", "dask", "xarray", "h5py", "tables", "openpyxl", "xlrd",
    "xlsxwriter", "python-docx", "python-pptx", "pypdf", "pdfplumber", "reportlab", "pillow",
    "opencv-python", "imageio", "scikit-image", "shapely", "geopandas", "pyproj", "folium",
    # ML / AI
    "torch", "torchvision", "tensorflow", "keras", "jax", "transformers", "datasets", "tokenizers",
    "accelerate", "sentence-transformers", "langchain", "llama-index", "openai", "anthropic",
    "tiktoken", "huggingface-hub", "safetensors", "onnx", "onnxruntime", "spacy", "nltk", "gensim",
    "mlflow", "wandb", "optuna", "ray", "gradio",
    # infra / cloud / db
    "boto3", "botocore", "s3fs", "google-cloud-storage", "google-cloud-bigquery", "azure-storage-blob",
    "azure-identity", "kubernetes", "docker", "ansible-core", "fabric", "invoke", "salt",
    "sqlalchemy", "alembic", "psycopg2-binary", "psycopg", "pymysql", "mysqlclient", "pymongo",
    "motor", "redis", "celery", "kombu", "rq", "dramatiq", "kafka-python", "confluent-kafka", "pika",
    "elasticsearch", "opensearch-py", "cassandra-driver", "peewee", "tortoise-orm", "sqlmodel",
    # tooling
    "pytest", "pytest-cov", "pytest-mock", "pytest-asyncio", "pytest-xdist", "hypothesis", "tox",
    "nox", "coverage", "mypy", "pyright", "ruff", "black", "isort", "flake8", "pylint", "bandit",
    "pre-commit", "poetry", "poetry-core", "hatchling", "setuptools-scm", "build", "twine", "wheel",
    "pip-tools", "pipenv", "virtualenv", "uv", "cython", "pybind11", "cffi", "maturin",
    "sphinx", "mkdocs", "mkdocs-material", "jupyter", "jupyterlab", "notebook", "ipython",
    "ipykernel", "nbconvert", "papermill",
    # utilities
    "click", "typer", "rich", "textual", "tqdm", "colorama", "termcolor", "tabulate", "prettytable",
    "pydantic", "attrs", "marshmallow", "cerberus", "jsonschema", "pyyaml", "toml", "tomli",
    "python-dotenv", "dynaconf", "loguru", "structlog", "python-dateutil", "pendulum", "arrow",
    "pytz", "tzdata", "babel", "chardet", "charset-normalizer", "idna", "urllib3", "certifi",
    "beautifulsoup4", "lxml", "html5lib", "scrapy", "selenium", "playwright", "pyppeteer",
    "psutil", "watchdog", "schedule", "apscheduler", "tenacity", "backoff", "cachetools",
    "diskcache", "joblib", "more-itertools", "toolz", "boltons", "sh", "pexpect", "plumbum",
    "pyinstaller", "nuitka", "py2app", "pywin32", "pyautogui", "pynput", "keyboard", "pyperclip",
    "python-telegram-bot", "discord.py", "slack-sdk", "tweepy", "praw", "sentry-sdk", "ddtrace",
    "prometheus-client", "opentelemetry-api", "grpcio", "protobuf", "thrift", "msgpack", "orjson",
    "ujson", "simplejson",
]
