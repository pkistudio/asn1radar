# ASN.1 Radar の公開手順

[ブラウザ版](https://pkistudio.github.io/asn1radar/) · [配布ファイル](https://github.com/pkistudio/asn1radar/releases/latest) · [Actions の実行履歴](https://github.com/pkistudio/asn1radar/actions/workflows/pages.yml)

## 通常の更新とバージョンアップ

1. 作業ブランチで変更し、`npm ci` と `npm run verify` を実行します。ブラウザ試験には Chromium を使います。
2. **新しいリリースを公開する場合だけ**、例えば `npm version patch --no-git-tag-version` で `package.json` と `package-lock.json` を更新し、両方をコミットします。機能追加には `minor`、互換性のない更新には `major` も指定できます。バージョンは先頭に v を付けない X.Y.Z です。タグは Actions が作成します。
3. PR を開きます。Windows と Linux の試験が通ると、実行画面の Artifacts にある `pki-downloads-*` で配布予定のファイルを確認できます。PR からサイトやリリースは公開されません。
4. 内容を確認し、公開する変更を `main` にマージします。**バージョンを上げた変更のマージでリリース公開まで進みます。**

| 実行条件 | Pages | GitHub Release |
| --- | --- | --- |
| PR | 変更なし | プレビュー用ファイルを作成 |
| `main` への反映、バージョン据え置き | 更新・照合 | 変更なし |
| `main` への反映、バージョン上昇 | 更新・照合 | タグ作成・公開・ダウンロード照合 |
| 手動実行、バージョン欄は空 | 更新・照合 | 変更なし |
| 手動実行、現行の X.Y.Z を指定 | 更新・照合 | 該当版の作成、再開または照合 |

## 自動で確認する内容

- [Radar のワークフロー](../.github/workflows/pages.yml) が型、コア、CLI、配布 HTML の CSP を検査します。Linux の Chromium では 2 種類の署名済み PDF、オフライン、HTML 単体での直接起動も確認します。
- [配布準備スクリプト](../scripts/stage-release.mjs) はビルド済み HTML と現在のバージョンを照合し、push 直前のコミットと比較します。PR ではベースのコミットを使います。バージョンの引き下げやロックファイルとの不一致はエラーになります。
- [PKI Studio 共通処理](https://github.com/pkistudio/managedrules/blob/e2ffdb93a1ebbdd2c17c2d7c496bb03b592f5755/.github/workflows/pages-release.yml) が ZIP と SHA-256 一覧を生成し、テスト済みの `site/index.html` だけを Pages に配信します。公開された HTML を取得してバイト列の SHA-256 を照合します。
- リリース対象のときは同じコミットを対象に `vX.Y.Z` の下書きを作成します。製品の案内、ダウンロードリンク、GitHub が生成した変更履歴をリリースノートにまとめます。添付した全ファイルのサイズと SHA-256 を照合してから公開し、タグが指すコミットと、一般公開 URL からダウンロードした全ファイルの内容を確認します。

## 配布ファイル

| ファイル | 内容 |
| --- | --- |
| `ASN1-Radar.html` | Pages と同じ単体 HTML |
| `ASN1-Radar-offline.zip` | HTML、操作ガイド、サンプル、照合用 CMS |
| `ASN1-Radar-samples.zip` | 署名済み PDF 2 件、照合用 CMS、HEX と Base64、バイナリと定義例 |
| `ASN1-Radar-benchmarks.zip` | 測定用入力 8 件と比較用の v0.2.0 の実測値 |
| `signed-pkcs7.pdf`、`signed-cades.pdf`、`encoded-fields.txt` | 個別にダウンロードできる試料 |
| `SHA256SUMS.txt` | 上記 7 ファイルのチェックサム |

試料には公開済みの人工データを使用します。自己署名のサンプルに使った秘密鍵は含みません。`npm run stage:release` を実行すると、配布の入力だけを新しい `release-input/` に作成できます。既存のディレクトリには書き込みません。別の出力場所を使う場合は `npm run stage:release -- <新しいディレクトリ>` を指定します。

## 失敗時の再開

- **同じコミットがまだ main の先頭にあるとき**は、Actions で該当する実行を開き、**Re-run failed jobs** を選びます。成果物の保持期間は 7 日です。下書きの対象コミットとファイルの内容が一致する場合は、不足分だけを添付します。
- **先頭が進んだ場合や成果物が期限切れの場合**は、最新のビルドを確認し、[Actions](https://github.com/pkistudio/asn1radar/actions/workflows/pages.yml) → **Run workflow** で `main` を選びます。リリースも行うときだけ `release_version` に現行の数字を正確に入力します。例として `0.2.1` の形式です。
- 他のタグや下書きとの衝突、ファイルの不一致がある場合は停止します。公開済みのファイルやタグを上書きしません。公開後のダウンロード検査でエラーが出た場合はリリースが公開されたままなので、再照合してから判断します。内容を修正する場合は新しいバージョンを用意します。

## 他の PKI Studio 製品で使う場合

[共通処理の導入ガイド](https://github.com/pkistudio/managedrules/blob/e2ffdb93a1ebbdd2c17c2d7c496bb03b592f5755/docs/pages-release.md) と [呼び出し例](https://github.com/pkistudio/managedrules/blob/e2ffdb93a1ebbdd2c17c2d7c496bb03b592f5755/rules/workflows/pages-release.yml) を参照してください。各製品がビルド、試験、バージョンの取得と公開ファイルの選別を担当します。複数ファイルのサイトは `standalone: false`、v なしのタグを使う製品は `tag-prefix: ''` を指定します。

Settings → Pages の Source には GitHub Actions を指定します。共通処理の参照は確認済みコミットに固定します。通常の `GITHUB_TOKEN` を使い、Pages 配信とリリース公開のジョブにそれぞれ必要な書き込み権限を割り当てます。PAT の登録や既定の権限変更は不要です。npm、Wiki、WordPress への公開は対象に含めていません。
