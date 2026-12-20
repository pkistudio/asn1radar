**ASN.1 Radar v{{version}}**　[操作ガイド](https://github.com/pkistudio/asn1radar/blob/{{version}}/docs/guide.ja.md) · [CLI / API](https://github.com/pkistudio/asn1radar/blob/{{version}}/README.md)

### CLI と API

- [`pkistudio-asn1radar-{{version}}.tgz`](https://github.com/pkistudio/asn1radar/releases/download/{{version}}/pkistudio-asn1radar-{{version}}.tgz) には Node.js 24 以降向けの CLI、ESM、TypeScript 型定義を収録しています。
- ダウンロード後に `npm install ./pkistudio-asn1radar-{{version}}.tgz` でインストールできます。`npx asn1radar scan signed-pkcs7.pdf --profile pki` で下記の試料を調べられます。
- ASN.1 Radar は [MIT ライセンス](https://github.com/pkistudio/asn1radar/blob/{{version}}/LICENSE) で配布します。ブラウザ版はインストール不要です。

The npm archive includes the command-line scanner, ESM API and TypeScript declarations. It requires Node.js 24 or later. The browser and offline HTML work without Node.js.

### 使い方

- `ASN1-Radar.html` は単体で開けます。`ASN1-Radar-offline.zip` は同じ HTML に日本語の操作ガイドとサンプル一式を同梱しています。
- 署名済みの `signed-pkcs7.pdf` または `signed-cades.pdf` を開き、既定の Standard / DER で `signedData` を検索してください。サンプル ZIP の `reference/` に照合用の CMS が入っています。
- `encoded-fields.txt` は「サンプル」→「HEX と Base64」と共通です。Deep では前置データの後ろにある公開鍵情報も見つかります。性能測定用の ZIP には入力 8 件と比較用の v0.2.0 の測定結果を収録しています。

入力はブラウザ内で処理されます。PDF は自己署名証明書を使ったテスト用です。Radar は署名の有効性や証明書の信頼性を検証しません。

Open the standalone HTML or unpack the offline ZIP with the guide and samples. Try either test PDF in Standard mode and search for `signedData`. The SHA-256 manifest covers all downloads. Radar inspects ASN.1 structures locally and does not verify signatures or trust.
