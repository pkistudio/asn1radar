**ASN.1 Radar v{{version}}**　[操作ガイド](https://github.com/pkistudio/asn1radar/blob/v{{version}}/docs/guide.ja.md) · [CLI / API](https://github.com/pkistudio/asn1radar/blob/v{{version}}/README.md)

### v0.2.2 の変更

- Node.js の任意の型比較機能を ASN.1 Definition Sifter から [ASN.1 Resolver 0.1.3](https://github.com/pkistudio/asn1resolver/releases/tag/0.1.3) に移行しました。旧ライブラリと、そこから参照していた ASN.1 Instance Builder、PkiStudioJS はインストールされません。
- 新しい比較用 API は `@pkistudio/asn1radar/resolver` の `createResolver` です。従来の `createSifter` と `toSifterNode` は互換用の別名として残しました。比較時の候補や順位、点数が変わる場合があります。
- ブラウザと CLI の探索、型判定、制約検査に変更はありません。既定の探索レベルは Standard です。

The optional Node.js comparison API now uses ASN.1 Resolver 0.1.3. The previous function names remain available as aliases. Comparison rankings may change. Browser and CLI scanning are unchanged.

### 使い方

- `ASN1-Radar.html` は単体で開けます。`ASN1-Radar-offline.zip` は同じ HTML に日本語の操作ガイドとサンプル一式を同梱しています。
- 署名済みの `signed-pkcs7.pdf` または `signed-cades.pdf` を開き、既定の Standard / DER で `signedData` を検索してください。サンプル ZIP の `reference/` に照合用の CMS が入っています。
- `encoded-fields.txt` は「サンプル」→「HEX と Base64」と共通です。Deep では前置データの後ろにある公開鍵情報も見つかります。性能測定用の ZIP には入力 8 件と比較用の v0.2.0 の測定結果を収録しています。

入力はブラウザ内で処理されます。PDF は自己署名証明書を使ったテスト用です。Radar は署名の有効性や証明書の信頼性を検証しません。

Open the standalone HTML or unpack the offline ZIP with the guide and samples. Try either test PDF in Standard mode and search for `signedData`. The SHA-256 manifest covers all downloads. Radar inspects ASN.1 structures locally and does not verify signatures or trust.
