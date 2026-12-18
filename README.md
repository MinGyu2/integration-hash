# integration-hash

**한국어** | [English](README.en.md)

Rust로 작성한 빠른 스트리밍 방식의 다중 알고리즘 암호학적 파일 해시 CLI입니다.
파일이나 표준 입력을 **한 번만 읽으면서** 최대 17개의 다이제스트를 동시에 계산합니다.
입력은 256 KiB 단위로 나누어 읽으며, 파일 전체를 메모리에 올리지 않습니다.

## 빌드

```sh
cargo build --release          # 바이너리: target/release/integration-hash
cargo test                     # 단위 테스트 + CLI 통합 테스트
cargo clippy --all-targets -- -D warnings
cargo fmt --check
```

## WebAssembly

`wasm-pack`으로 브라우저와 Node.js에서 쓸 수 있는 WebAssembly 모듈을 빌드할 수 있습니다.

```sh
wasm-pack build --release --target web      # 결과물: pkg/ (integration_hash.js, .wasm, .d.ts)
# 번들러용은 --target bundler, Node.js(CommonJS)용은 --target nodejs
```

```js
import init, { MultiHasher, hash, algorithms } from "./pkg/integration_hash.js";
await init();

// 스트리밍: 큰 파일도 청크 단위로 넣으면 메모리를 적게 씁니다.
const h = new MultiHasher("sha256,lsh256", undefined);   // "all" 또는 ""는 전체
for await (const chunk of file.stream()) h.update(chunk);
const { size, hashes } = JSON.parse(h.finalize());        // finalize 후 객체는 소멸

// 한 번에: 세 번째 인자는 XOF 출력 길이(바이트, 선택)
JSON.parse(hash("shake256", new TextEncoder().encode("abc"), 32));
JSON.parse(algorithms());                                  // 알고리즘 메타데이터 목록
```

- 결과는 `{"size": ..., "hashes": {...}}` 형태의 JSON 문자열이며, 알고리즘 순서를 유지합니다.
- 알 수 없는 알고리즘이나 잘못된 `xof_len`(정수가 아닌 값, 0 이하, 65536 초과)은 JS 예외로 던집니다.
- WASM 모듈은 단일 스레드로 동작하며, 파일 시스템에는 접근하지 않습니다. 데이터는 JS에서 넘겨줍니다.
- CLI 자체를 WASI(`wasm32-wasip1`)로 빌드하려면 해당 타깃이 설치된 툴체인이 필요합니다.

### 브라우저 데모

`demo/`에 빌드 도구 없이 바로 쓰는 데모 페이지가 있습니다. 파일(끌어다 놓기)이나 텍스트를
해시하고, 알고리즘 선택, XOF 길이, 해시 검증, 진행률·처리 속도 표시, 결과 복사와 JSON
다운로드를 지원합니다. 계산은 Web Worker에서 하므로 큰 파일도 화면이 멈추지 않고, 데이터는
서버로 전송되지 않습니다.

```sh
wasm-pack build --release --target web     # pkg/ 생성 (데모가 ../pkg/를 불러옴)
python3 -m http.server 8000                # 저장소 루트에서 실행
# 브라우저에서 http://localhost:8000/demo/ 열기
```

ES 모듈과 Worker를 쓰기 때문에 `file://`로 직접 열면 동작하지 않으니 HTTP로 띄워야 합니다.
`http://localhost:8000/demo/?selftest`로 열면 브라우저 안에서 자체 테스트를 실행하고
결과(`SELFTEST: PASS`/`FAIL`)를 페이지에 표시합니다.

## 사용법

```text
integration-hash [OPTIONS] <FILE>

  <FILE>                       해시할 파일. '-'를 주면 표준 입력을 읽음
  -a, --algo <ALGO>            알고리즘. 쉼표로 구분하거나 여러 번 지정 가능 [기본값: all]
      --list                   지원 알고리즘을 분류별로 출력
      --xof-len <BYTES>        shake128, shake256, blake3의 출력 길이 (1..=65536)
  -f, --format <FORMAT>        text (기본값) | json | plain
      --verify <EXPECTED_HEX>  한 알고리즘의 다이제스트와 비교해 OK/MISMATCH 출력
```

예시:

```sh
integration-hash file.iso                         # 17개 알고리즘 전체, 정렬된 표
integration-hash -a sha256 file.iso               # sha256  <hex>
integration-hash -a sha256,blake3 -a lsh256 file.iso
integration-hash -a sha256 -f plain file.iso      # <hex>  file.iso  (sha256sum 형식)
integration-hash -a md5,sha1 -f plain file.iso    # md5:<hex>  file.iso / sha1:<hex>  file.iso
integration-hash -f json file.iso                 # {"file": ..., "size": ..., "hashes": {...}}
integration-hash -a shake256 --xof-len 128 file.iso
cat file.iso | integration-hash -a sm3 -
integration-hash -a sha256 --verify "$EXPECTED_SHA256" file.iso && echo verified
```

`--verify`는 `-a`로 알고리즘을 정확히 하나만 지정해야 쓸 수 있고, 대소문자는 구분하지
않습니다. 기댓값은 해당 알고리즘의 다이제스트 길이와 정확히 같아야 합니다. XOF 알고리즘은
`--xof-len`으로 정한 길이를 기준으로 합니다. 길이가 다르면 파일을 읽기 전에 입력 오류(종료
코드 2)로 처리합니다. `--list`는 파일이나 다른 옵션과 함께 쓸 수 없으므로, 검증이 무시된 채
성공으로 끝나는 일이 없습니다.

`plain` 출력의 파일명은 원본 바이트 그대로 쓰고, GNU coreutils와 같은 방식으로
이스케이프합니다. 이름에 `\`, 줄바꿈, 캐리지 리턴이 있으면 각각 `\\`, `\n`, `\r`로 바꾸고
줄 맨 앞에 `\`를 붙입니다. 그래서 출력을 `sha256sum -c`로 그대로 검증할 수 있습니다.
`json` 출력에서 `"file"`은 손실된 표현만 담을 수 있으므로, 파일명이 올바른 UTF-8이 아니면
정확한 바이트를 담은 `"file_hex"` 필드를 함께 출력합니다.

파일명 무손실은 이름이 임의의 바이트열인 **Unix**에서만 보장됩니다. Windows 등 다른
플랫폼에서는 올바른 유니코드가 아닌 이름(예: 짝이 없는 UTF-16 서로게이트가 있는 이름)이
잘못된 부분을 U+FFFD로 바꾼 채 출력되며, `"file_hex"` 필드도 붙지 않습니다. 올바른 유니코드
이름은 어느 플랫폼에서나 정확하게 출력됩니다.

종료 코드는 다음과 같습니다. `0`은 성공 또는 `OK`, `1`은 `--verify` 불일치, `2`는 오류입니다.
오류에는 없거나 읽을 수 없는 파일, 디렉터리, 알 수 없는 알고리즘, 잘못된 `--xof-len`
(예: `0`), 형식이 잘못된 `--verify` 값이 포함되며, 모두 stderr에 메시지를 출력합니다.

## 지원 알고리즘

| 이름          | 알고리즘                          | 출력          | 표준                        | 구현 |
|---------------|-----------------------------------|---------------|-----------------------------|------|
| `sha256`      | SHA-256                           | 256비트       | FIPS 180-4                  | `sha2` |
| `sha512`      | SHA-512                           | 512비트       | FIPS 180-4                  | `sha2` |
| `sha3-256`    | SHA3-256                          | 256비트       | FIPS 202                    | `sha3` |
| `sha3-512`    | SHA3-512                          | 512비트       | FIPS 202                    | `sha3` |
| `shake128`    | SHAKE128 (XOF)                    | 기본 32바이트 | FIPS 202                    | `shake` (RustCrypto) |
| `shake256`    | SHAKE256 (XOF)                    | 기본 64바이트 | FIPS 202                    | `shake` (RustCrypto) |
| `blake2b`     | BLAKE2b-512                       | 512비트       | RFC 7693                    | `blake2` |
| `blake2s`     | BLAKE2s-256                       | 256비트       | RFC 7693                    | `blake2` |
| `blake3`      | BLAKE3 (해시 모드, XOF)           | 기본 32바이트 | BLAKE3 명세                 | `blake3` (공식) |
| `lsh256`      | KISA LSH-256-256                  | 256비트       | KS X 3262                   | **순수 Rust, `src/lsh.rs`** |
| `lsh512`      | KISA LSH-512-512                  | 512비트       | KS X 3262                   | **순수 Rust, `src/lsh.rs`** |
| `sm3`         | SM3                               | 256비트       | GB/T 32905-2016 (OSCCA)     | `sm3` |
| `streebog256` | Streebog-256                      | 256비트       | GOST R 34.11-2012, RFC 6986 | `streebog` |
| `streebog512` | Streebog-512                      | 512비트       | GOST R 34.11-2012, RFC 6986 | `streebog` |
| `ascon-hash`  | Ascon-Hash256                     | 256비트       | NIST SP 800-232             | `ascon-hash` 0.4 |
| `md5`         | MD5 **[DEPRECATED - legacy only]**   | 128비트    | RFC 1321                    | `md-5` |
| `sha1`        | SHA-1 **[DEPRECATED - legacy only]** | 160비트    | FIPS 180-4                  | `sha1` |

MD5와 SHA-1은 충돌 저항성이 깨진 알고리즘입니다. 기존 레거시 체크섬을 확인하는 용도로만
포함했습니다.

### Ascon 변형

`ascon-hash`는 **NIST SP 800-232에서 최종 확정된 Ascon-Hash256**입니다(`ascon-hash` 0.4
크레이트로 구현). CAESAR/LWC 공모 당시의 표준화 이전 버전인 Ascon-Hash v1.2와는 **다릅니다**.
v1.2는 IV와 바이트 순서가 달라 다른 다이제스트를 냅니다. 예를 들어 빈 입력의 다이제스트는
`0b3be585…4d92b2`이며, NIST KAT와 일치합니다.

### KISA LSH

crates.io에는 검증되고 꾸준히 관리되는 LSH 크레이트가 없어서, LSH-256-256과 LSH-512-512를
KS X 3262 명세를 바탕으로 순수 Rust로 직접 구현했습니다(`src/lsh.rs`). IV, 단계 상수,
회전량, 워드 치환, 메시지 확장을 모두 명세대로 따릅니다. `tests/data/`에 있는 변형별
147개의 기지 답 테스트(KAT) 벡터로 검증합니다. 이 벡터는 KISA 참조 구현으로 생성한 것으로
(Crypto++ 테스트 모음에서 가져옴), 0바이트부터 65 536바이트까지의 메시지를 포함합니다.
KISA의 "abc" 예제도 함께 확인합니다.

## 설계

- `StreamHasher` 트레이트(`update`, `finalize_hex`). RustCrypto `Digest` 타입, XOF, BLAKE3,
  LSH를 포함한 모든 알고리즘이 이 트레이트로 감싸져 있습니다.
- 단일 패스: 입력은 256 KiB 단위로 한 번만 읽습니다. 알고리즘을 여러 개 고르면 해셔마다
  별도 스레드에서 실행되고, 크기가 제한된 큐를 통해 읽기 전용 청크를 공유받습니다. 전체 소요
  시간은 가장 느린 알고리즘 하나와 비슷하고, 메모리는 입력 크기와 관계없이 수 MiB 수준입니다.
- 모듈: `algorithm`(알고리즘 목록과 메타데이터), `hasher`(트레이트와 파이프라인), `lsh`,
  `cli`(clap derive), `output`(text/plain/json/list), `app`(실행과 종료 코드).

## 테스트

- `src/test_vectors.rs`는 17개 알고리즘 모두를 빈 입력, `"abc"`, 256바이트를 넘는 다중 블록
  입력으로 검증합니다. 각 벡터를 한 번에 해시하는 방식, 1~13바이트씩 불규칙하게 읽는 스트리밍
  방식, 병렬 파이프라인 방식으로 모두 확인합니다.
  - 공식 출처: FIPS/RFC 예제, RFC 6986의 Streebog 예제 M1/M2, BLAKE3 `test_vectors.json`,
    NIST Ascon-Hash256 KAT, KISA LSH KAT.
  - 그 밖의 다중 블록 값은 OpenSSL로 교차 검증했습니다.
  - 공개된 벡터가 없는 일부 값(Streebog와 Ascon의 `"abc"`, Streebog의 300바이트 입력)은
    회귀 값으로 고정하고 그렇다고 표시해 두었습니다.
- `tests/cli.rs`는 컴파일된 바이너리를 직접 실행해 확인합니다. `--algo all`, 단일 알고리즘,
  반복 및 쉼표 구분 `-a`, 모든 출력 형식, `--xof-len`, 표준 입력(`-`), `--verify` 일치와
  불일치 및 종료 코드, 각종 오류 상황을 다룹니다.

## 라이선스

다음 중 하나를 선택해 사용할 수 있습니다.

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) 또는 <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT 라이선스 ([LICENSE-MIT](LICENSE-MIT) 또는 <https://opensource.org/licenses/MIT>)

`tests/data/`의 LSH KAT 벡터는 Crypto++ 테스트 모음에서 가져왔습니다(퍼블릭 도메인 / Boost
Software License 1.0).

별도로 명시하지 않는 한, 이 프로젝트에 포함되도록 의도적으로 제출한 기여물은 Apache-2.0
라이선스에서 정의한 바에 따라 추가 조건 없이 위와 같은 듀얼 라이선스로 제공됩니다.

참고: 라이선스의 법적 효력은 영문 원문(`LICENSE-APACHE`, `LICENSE-MIT`)을 기준으로 합니다.
