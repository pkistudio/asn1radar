# ASN.1 Radar

[ブラウザで開く / Open ASN.1 Radar](https://pkistudio.github.io/asn1radar/) · [最新版のダウンロード](https://github.com/pkistudio/asn1radar/releases/latest) · [操作ガイド](docs/guide.ja.md) · [実装範囲と試験](docs/progress.md) · [npm](https://www.npmjs.com/package/@pkistudio/asn1radar) · [MIT](LICENSE)

ASN.1 Radar は、バイナリや埋め込まれた HEX・Base64 から DER・BER 構造を探す PKI Studio ファミリーのツールです。候補の位置、型、判定の根拠、曖昧さを確認し、デコード済みの ASN.1 を再符号化せずに保存できます。

A local DER and BER scanner. Choose **Fast** for raw bytes, **Standard** (default) to also search HEX and Base64 fields with a plausible leading ASN.1 header, or **Deep** to find structures inside decoded fields. Inspect source offsets, extracted bytes, relationships, types and evidence. The Japanese and English UI, fonts and worker are bundled into one HTML file. Identification does not verify signatures, certification paths, validity or revocation.

![人工試料で証明書と署名要求を確認する日本語画面](https://raw.githubusercontent.com/pkistudio/asn1radar/main/docs/screenshot-ja.png)

## ブラウザで使う

1. [ASN.1 Radar](https://pkistudio.github.io/asn1radar/) を開くと、1 KiB の人工試料を自動で走査します。色の付いた領域か結果の行を選びます。
2. 「ファイルを開く」またはドロップで手元のファイルを読み込みます。「貼り付け」は HEX、PEM、Base64、混在テキストに対応します。
3. 「判定根拠」「構造ツリー」「16進表示」を切り替えます。完全な候補は右側の保存ボタンで切り出し、[DerEditor](https://pkistudio.github.io/dereditor/) にファイルとして渡せます。
4. BER 不定長は「BER」、独自の ASN.1 モジュールは「スキャン設定」から選択します。未知の構造は「定義を推測」で別途集計できます。

[署名済み PDF（PKCS#7）](https://github.com/pkistudio/asn1radar/releases/latest/download/signed-pkcs7.pdf) · [署名済み PDF（CAdES）](https://github.com/pkistudio/asn1radar/releases/latest/download/signed-cades.pdf) · [サンプル一式](https://github.com/pkistudio/asn1radar/releases/latest/download/ASN1-Radar-samples.zip) · [オフライン版](https://github.com/pkistudio/asn1radar/releases/latest/download/ASN1-Radar-offline.zip)

### 探索レベル

上部のボタンを切り替えると、開いている入力を再走査します。まず「サンプル」→「HEX と Base64」で試せます。

| レベル | 探索範囲 | サンプルで見つかる主な構造 |
| --- | --- | --- |
| Fast | 生バイトのみ | 埋め込み文字列のデコードなし |
| **Standard（既定）** | 生バイトと、先頭のタグ・長さが合う HEX・Base64 | HEX の証明書、Base64 の署名要求 |
| Deep | 生バイトと、HEX・Base64 をデコードした中の任意の位置 | 上記に加え、先頭に別のデータが付いた公開鍵情報 |

署名済み PDF は Standard で開き、`signedData` を検索します。例えば `/Contents <3082…>` にある CMS ContentInfo の保存時には、HEX をデコードし、末尾の予約領域を除いた TLV だけを取り出せます。PDF の構文、署名対象範囲、署名の正当性は検証しません。探索の上限と位置の読み方は[操作ガイド](docs/guide.ja.md)を参照してください。

**プライバシー**　入力と結果はブラウザのメモリ内で処理します。ネットワーク接続を CSP の `connect-src 'none'` で制限し、外部ライブラリやフォントも実行時に取得しません。コピーやダウンロードで外部に取り出したデータは利用者側で管理してください。入力に秘密情報が含まれる場合は、信頼できる環境で配布物を確認してから使用してください。

**判定の範囲**　同じバイト列に複数の定義が適合する場合があります。スコアは候補を並べるための値です。署名、証明書チェーン、現在日時での有効性、失効状態は検証しません。暗号化や圧縮された内容を展開する機能はありません。

## npm で CLI と API を使う

Node.js 24 以降で使えます。ブラウザ版を使うだけならインストールは不要です。

```sh
npm install @pkistudio/asn1radar
npx asn1radar --help
npx asn1radar scan signed-pkcs7.pdf --profile pki --min-confidence medium
```

上の例は [署名済み PDF](https://github.com/pkistudio/asn1radar/releases/latest/download/signed-pkcs7.pdf) を作業フォルダに保存して実行します。出力中の `PKI.ContentInfo` と `signedData` が CMS の目印です。API は ESM と TypeScript 型定義を同梱しています。比較用の ASN.1 Resolver が不要な場合は、インストール時に `--omit=optional` を付けられます。

## ソースからのローカルビルド

リポジトリのルートで次を実行します。

```sh
npm ci
npm run verify
npm run serve
```

[ローカル画面](http://127.0.0.1:4173/asn1radar/) または生成された `site/index.html` を開きます。HTML 単体でも使用できます。管理ポリシーで `file:` を禁止しているブラウザではローカル HTTP または Pages を利用してください。

| コマンド | 用途 |
| --- | --- |
| `npm run check` | コアと画面の TypeScript strict 検査 |
| `npm run build` | `dist/` の ESM・型宣言・CLI と `site/index.html` を生成 |
| `npm test` | ビルドして API、適合試料、固定シード変異、CLI を試験 |
| `npm run verify` | 型検査、ビルド、上記試験、配布物と CSP の監査 |
| `npm run test:package` | ビルド後に npm 配布物の内容と新規インストール、CLI、API、任意依存の有無を検査 |
| `npm run test:browser` | ビルド済み画面を Playwright で試験。Linux のシステム Chromium または Playwright 付属 Chromium を利用 |
| `npm run test:browser:offline` | 直接ファイルを開ける環境で、ネットワーク切断時の動作を確認 |
| `npm run stage:release` | ビルド済み HTML と配布対象のガイド・サンプルを新規の `release-input/` に準備 |
| `npm run test:roots` | Node.js 同梱の公開ルート証明書を生バイト、HEX、Base64 で照合 |
| `npm run bench` / `npm run bench:long` | 固定 1 MiB 試料の比較 / 1 GiB の連続入力試験 |

CI 以外で Playwright の Chromium が必要な場合は `npx playwright install chromium` を実行します。実行パスは `CHROMIUM_PATH` でも指定できます。

## CLI

以下はビルド済みのリポジトリでの例です。npm からインストールした場合は `node dist/cli.js` を `npx asn1radar` に置き換えてください。

```sh
node --input-type=module -e "import {writeFileSync} from 'node:fs'; writeFileSync('sample.bin', Buffer.from('aabb3006020101020103ff300302017f','hex'), {flag:'wx'})"
node dist/cli.js scan sample.bin --mode der --roots sequence
node dist/cli.js scan sample.bin --schema test/fixtures/radar.asn1 --roots schema
node dist/cli.js scan - --profile pki --min-confidence medium
node dist/cli.js scan signed.pdf --level standard --profile pki --extract-dir cms-and-other-hits
node dist/cli.js scan trace.txt --level deep --profile pki
node dist/cli.js scan captures.bin --mode ber --partials --extract-dir found
node dist/cli.js infer records.bin --out proposals.asn1 --report report.json
node dist/cli.js --help
```

最初の試料では `[2,10)` と `[11,16)` の 2 件を検出します。定義を指定すると、前者は `RadarTest.Pair` と `RadarTest.Range` の両方に一致します。範囲は 0 始まり、終端を含みません。

- CLI はファイルまたは標準入力 `-` を読みます。既定は `--level standard --mode der --roots containers --format ndjson` です。`--level fast` で生バイトだけを調べます。Web 版では PKI 定義が初期状態で有効です。CLI では `--profile pki` を付けます。
- `--roots sequence` は SEQUENCE、`containers` は SEQUENCE と SET、`schema` は定義で開始可能なタグ、`all` はすべての開始タグを調べます。短い偶然の一致に注意してください。
- `--schema` は繰り返し指定できます。`--profile pki` と併用できます。`--partials` は完全な子要素がある未完構造を報告します。`--extract-dir` は出力対象の完全な候補だけを抽出し、既存ファイルを上書きしません。
- イベントは標準出力、エラーは標準エラーに出ます。終了コードは正常 0（検出なしを含む）、I/O・内部エラー 1、設定・定義エラー 2、上限による探索の欠落あり 3 です。
- `infer` には複数ファイルを指定できます。別標本での再検査にはローカルファイルを使用してください。標準入力は再読み込みできないため未検証と記録します。定義案がなければレポートだけを書き出します。

## TypeScript / JavaScript API

ブラウザと CLI の探索には `discoverStream` を使います。既定の `level` は `standard` です。既存の `scan`、`scanStream`、`createScanner` と定義推測は生バイト専用です。

```js
import { discoverStream, decodeFinding } from '@pkistudio/asn1radar';

const bytes = new TextEncoder().encode('record="MAMCAQE="');
for await (const event of discoverStream([{ kind: 'bytes', bytes }])) {
  if (event.kind !== 'hit') continue;
  const f = event.finding;
  const source = bytes.subarray(Number(f.start), Number(f.end));
  console.log(f.decoded?.encoding, decodeFinding(source, f)); // 30 03 02 01 01 (hex)
}
```

文字列を含む場合、同じ入力範囲の生バイトとデコード後の構造がそれぞれ候補になります。デコード後の検出は文字列の区切りで報告されるため、入力上の位置順とは限りません。再読み込みできない入力では `includeBytes: true` で各ヒットの TLV を受け取れます。

```js
import { compileSchema, createScanner, scan, scanStream, jsonReplacer } from '@pkistudio/asn1radar';

const schema = compileSchema({ profile: 'pki' });
const bytes = Uint8Array.of(0xaa, 0x30, 3, 2, 1, 9);
for (const event of scan(bytes, { schema })) {
  console.log(JSON.stringify(event, jsonReplacer));
}

const scanner = createScanner({ mode: 'ber', partials: true });
for (const event of scanner.push(Uint8Array.of(48, 6, 2, 1, 1))) console.log(event);
for (const event of scanner.gap(3n)) console.log(event);
for (const event of scanner.push(bytes)) console.log(event);
for (const event of scanner.finish()) console.log(event);

async function* chunks() {
  yield { kind: 'bytes', bytes };
  yield { kind: 'gap' };
  yield { kind: 'bytes', bytes };
}
for await (const event of scanStream(chunks(), { schema })) console.log(event);
```

`push`、`gap`、`finish` の返すイテレータは次の呼び出し前に最後まで消費します。中断時には走査を終了します。空チャンクと `gap(0n)` は状態を変えません。`gap(n)` は既知の欠損分だけ進み、`gap()` は新しいセグメントの位置 0 から再開します。絶対位置と集計は `bigint`、JSON では 10 進文字列です。元バイトの独立コピーが必要な場合だけ `includeBytes: true` を指定します。

イベントは `hit`、`relation`、`diagnostic`、`summary` です。構造が完結した順に通知し、同じ位置で確定した場合は開始位置で並べます。未完の長い親を待たずに子を通知します。後から確認できた親子関係は `relation` に記録します。

[`src/types.ts`](src/types.ts) に API の型と上限、[`docs/progress.md`](docs/progress.md) に実装の制限と試験を記載しています。

## GitHub Pages とリリース

[`npm-publish.yml`](.github/workflows/npm-publish.yml) が [`pages.yml`](.github/workflows/pages.yml) を呼び出し、Windows と Linux の試験後に配布物を確認します。PR では検査だけを行います。`main` の更新時には Pages を配信し、公開 HTML の SHA-256 を照合します。

バージョンを上げると、同じコミットの GitHub Release を公開し、全ファイルを再取得して照合します。初回の 0.2.3 は管理者がリリースに添付された npm パッケージを公開します。次回以降は GitHub Actions が同じアーカイブを Trusted Publishing で npm に公開し、`latest` と SHA-512 を確認します。

[公開・復旧手順](docs/releases.ja.md) · [実行履歴](https://github.com/pkistudio/asn1radar/actions/workflows/npm-publish.yml)

## ライセンス

ASN.1 Radar は [MIT License](LICENSE) で配布します。ブラウザ版のヘルプには本体と同梱素材のライセンスが入っています。

## 関連プロジェクト

- [ASN.1 Resolver](https://github.com/pkistudio/asn1resolver) の公開 API を、任意の比較用アダプター [`createResolver`](src/adapters/resolver.ts) から利用できます。通常の探索と制約検査は独立しています。
- [DerEditor](https://github.com/pkistudio/dereditor) の公開 Core API で抽出バイトを再読込する試験と、PKI Studio 共通のページアイコンを使用しています。
- Inter と IBM Plex Mono のフォント、アイコンのライセンスは画面のヘルプに同梱しています。

### Node.js で型候補を比較する

任意依存を含めてインストールすると、信頼できる定義と抽出済みの DER を使って比較できます。ブラウザ、CLI、標準の API は比較用パッケージを読み込みません。

```js
import { createResolver } from '@pkistudio/asn1radar/resolver';
const compare = createResolver({profile: 'pki'});
const bytes = Uint8Array.of(0x30, 5, 6, 3, 0x2b, 0x65, 0x70);
console.log(compare(bytes).map(c => [c.typeName, c.score]));
```

v0.2.2 から比較には任意依存の `@pkistudio/asn1resolver` 0.1.3 を使用します。構造に基づく比較では、制約を満たさない候補や同点の候補が返ることがあります。制約の確認には Radar の `compileSchema` を使用してください。

以前の `./sifter` の関数名 `createSifter` と `toSifterNode` は互換用の別名です。新しい呼び出しでは `./resolver` の `createResolver` と `toResolverNode` を使用してください。比較エンジンが変わるため、旧版と候補の順位や点数が異なる場合があります。
