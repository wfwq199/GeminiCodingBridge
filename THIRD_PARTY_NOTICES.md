# 第三方组件及许可

本仓库直接收录的 js-sha256 0.11.1 由 Chen, Yi-Cyuan 编写，按 MIT 分发。保留 [源码头](gcb/upload_ui/sha256.js) 和 [原版权及许可全文](gcb/upload_ui/LICENSE.txt)。项目根目录的 MIT 仅适用于项目作者拥有的部分。

## 独立安装的 Python 依赖

下表按与锁定 SHA-256 匹配的 Linux wheel 的 METADATA 整理。前 30 个用于 CPython 3.14 控制器，最后 3 个用于 Worker 的文档处理。发布包不含 wheel、虚拟环境或这些依赖的源码。以各发行物中的许可文件及其附带组件声明为准。

| 组件 | 版本 | 元数据许可标识 |
|---|---|---|
| annotated-types | 0.8.0 | MIT |
| anyio | 4.16.0 | MIT |
| attrs | 26.1.0 | MIT |
| certifi | 2026.11.20 | MPL-2.0 |
| cffi | 2.1.1 | MIT-0 |
| click | 8.5.1 | BSD-3-Clause |
| cryptography | 50.0.2 | Apache-2.0 OR BSD-3-Clause |
| h11 | 0.16.0 | MIT |
| httpcore | 1.0.9 | BSD-3-Clause |
| httpx | 0.29.0 | BSD-3-Clause |
| httpx-sse | 0.4.3 | MIT |
| idna | 3.20 | BSD-3-Clause |
| jsonschema | 4.26.0 | MIT |
| jsonschema-specifications | 2025.9.1 | MIT |
| mcp | 1.30.0 | MIT |
| pip | 26.3 | MIT |
| pycparser | 3.12 | BSD-3-Clause |
| pydantic | 2.14.4 | MIT |
| pydantic_core | 2.50.5 | MIT |
| pydantic-settings | 2.16.3 | MIT |
| PyJWT | 2.15.1 | MIT |
| python-dotenv | 1.2.4 | BSD-3-Clause |
| python-multipart | 0.0.34 | Apache-2.0 |
| referencing | 0.37.0 | MIT |
| rpds-py | 2026.9.1 | MIT |
| sse-starlette | 3.7.1 | BSD-3-Clause |
| starlette | 1.10.0 | BSD-3-Clause |
| typing_extensions | 4.16.0 | PSF-2.0 |
| typing-inspection | 0.4.5 | MIT |
| uvicorn | 0.54.0 | BSD-3-Clause |
| et_xmlfile | 2.0.0 | MIT |
| openpyxl | 3.1.5 | MIT |
| pypdf | 7.2.0 | BSD-3-Clause |

## 独立运行环境

本仓库不分发操作系统、Python、Node.js、npm 缓存、Vite、TypeScript、pytest、Keycloak、PostgreSQL、nginx、systemd 或隧道客户端。Worker 准备工具会单独下载并组装依赖。构建者如另行分发运行环境、容器或离线包，需核对实际解析的依赖及其许可证、署名和源码提供要求。此清单不代表运行环境的完整依赖清单。
