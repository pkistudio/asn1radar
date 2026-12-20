# ASN.1 Radar の公開手順

[ブラウザ版](https://pkistudio.github.io/asn1radar/) · [GitHub Release](https://github.com/pkistudio/asn1radar/releases/latest) · [npm](https://www.npmjs.com/package/@pkistudio/asn1radar) · [Actions](https://github.com/pkistudio/asn1radar/actions/workflows/npm-publish.yml)

## 通常のリリース

1. 作業ブランチで変更し、リリースする場合は `npm version patch --no-git-tag-version` で `package.json` と `package-lock.json` を更新します。必要に応じて `minor` や `major` を指定します。タグは自分で作らず Actions に任せます。0.2.3 以降のタグは `X.Y.Z` です。既存の `v0.2.2` 以前のタグは維持します。
2. Node.js 24 と npm で `npm ci`、`npm run verify`、`npm run test:package` を実行します。Chromium を使える環境で `npm run test:browser` と `npm run test:browser:offline` も実行します。
3. PR を開きます。Windows と Linux の試験が通ったら Actions の Artifacts で `pki-downloads-*` と `npm-package-*` を確認します。PR では配布物を公開しません。
4. 公開する変更を `main` にマージします。[公開ワークフロー](../.github/workflows/npm-publish.yml) で各ジョブと公開先を確認します。

| 実行条件 | Pages | GitHub Release | npm |
| --- | --- | --- | --- |
| PR | 検査のみ | 配布物の検査 | インストール試験 |
| `main` で版を据え置き | 更新・照合 | 変更なし | 変更なし |
| `main` で 0.2.3 に更新 | 更新・照合 | 公開・ダウンロード照合 | 検証済みファイルを管理者が初回公開 |
| `main` でそれ以降の版に更新 | 更新・照合 | 公開・ダウンロード照合 | 自動公開・照合 |
| `pages.yml` を手動実行 | 更新・照合 | バージョン指定時だけ復旧 | 変更なし |
| `npm-publish.yml` を手動実行 | 変更なし | 既存の版を確認 | 指定版の復旧のみ |

## 0.2.3 の初回公開

npm で Trusted Publishing を登録するにはパッケージが存在する必要があります。初回のみ管理者が [GitHub Release 0.2.3](https://github.com/pkistudio/asn1radar/releases/tag/0.2.3) から `pkistudio-asn1radar-0.2.3.tgz` と `SHA256SUMS.txt` を同じ空のフォルダにダウンロードします。正式なリリースに添付したアーカイブをそのまま使います。

次のコマンドで SHA-256 を比較します。一致しない場合は公開を中止します。

```sh
node --input-type=module -e "import {readFileSync} from 'node:fs'; import {createHash} from 'node:crypto'; const f='pkistudio-asn1radar-0.2.3.tgz'; const h=createHash('sha256').update(readFileSync(f)).digest('hex'); if (!readFileSync('SHA256SUMS.txt','utf8').split(/\\r?\\n/).includes(h+'  '+f)) throw Error('SHA-256 mismatch'); console.log(h)"
```

`npm login` の承認は npm 公式サイトで行います。`npm whoami` が `pkistudio` であることと、同名パッケージが未公開であることを確認してから公開します。公開が済んでいる場合は再実行せず、レジストリの内容を照合します。

```sh
npm login --auth-type=web --registry=https://registry.npmjs.org/
npm whoami --registry=https://registry.npmjs.org/
npm publish ./pkistudio-asn1radar-0.2.3.tgz --ignore-scripts --access public --registry=https://registry.npmjs.org/
npm view @pkistudio/asn1radar@latest version dist.integrity --registry=https://registry.npmjs.org/
```

`latest` が 0.2.3 になり、`dist.integrity` が Actions の初回公開ジョブに表示された SHA-512 と一致したら完了です。一時ログインを使った場合は `npm logout --registry=https://registry.npmjs.org/` でログアウトします。

## 次回以降の自動公開に必要な設定

1. [GitHub の Environments](https://github.com/pkistudio/asn1radar/settings/environments) で **New environment** を選び、`npm` を作成します。**Configure environment → Deployment branches and tags → Selected branches and tags** を選びます。**Add deployment branch or tag rule** で **Branch** に `main` を入力し、**Add rule** で保存します。タグやワイルドカードは追加しません。自動公開する場合、必須レビューや待機時間は設定しません。
2. 0.2.3 公開後、[npm のパッケージ設定](https://www.npmjs.com/package/@pkistudio/asn1radar/access) で **Settings → Trusted publishing → Add trusted publisher → GitHub Actions** を開き、次の値で保存します。[登録から2日以内](https://docs.npmjs.com/trusted-publishers/#trusted-publisher-configuration-expiry) に新しい接続を使って公開を成功させる必要があるので、次の版を出す直前に登録します。失効した場合は接続を作り直します。

| 項目 | 値 |
| --- | --- |
| Organization or user | `pkistudio` |
| Repository | `asn1radar` |
| Workflow filename | `npm-publish.yml` |
| Environment name | `npm` |
| Allowed actions | `npm publish` |

npm の CLI で設定する場合は、2要素認証が有効なパッケージ管理者が `npm trust github @pkistudio/asn1radar --repo pkistudio/asn1radar --file npm-publish.yml --env npm --allow-publish` を実行できます。GitHub に npm トークンを登録する必要はありません。

## 配布物と照合

[pages.yml](../.github/workflows/pages.yml) は型、コア、CLI、HTML の CSP、署名済み PDF 2件、オフラインでの動作を検査します。試料に署名用の秘密鍵は含みません。`npm run stage:release` で HTML とガイド、試料を新規の `release-input/` に準備し、`npm run test:package -- --stage` でインストール試験済みの npm パッケージを追加します。

| 配布ファイル | 内容 |
| --- | --- |
| `ASN1-Radar.html` | Pages と同じ HTML |
| `ASN1-Radar-offline.zip` | HTML、MIT ライセンス、日本語ガイド、サンプル、照合用 CMS |
| `ASN1-Radar-samples.zip` | 署名済み PDF、照合用 CMS、HEX・Base64、バイナリと定義例 |
| `ASN1-Radar-benchmarks.zip` | 測定用入力8件と v0.2.0 の実測値 |
| `signed-pkcs7.pdf`、`signed-cades.pdf`、`encoded-fields.txt` | 個別にダウンロードできる試料 |
| `pkistudio-asn1radar-X.Y.Z.tgz` | npm で使う CLI・API・型宣言・README・MIT ライセンス |
| `SHA256SUMS.txt` | 上記8ファイルのチェックサム |

[PKI Studio の共通処理](https://github.com/pkistudio/managedrules/blob/b75585e17d2d43f8e3ee515fa87e519f799f294f/docs/pages-release.md) には試験済みのデータだけを渡します。Pages の公開 HTML を再取得して SHA-256 を照合し、同じコミットの GitHub Release と全ファイルを検証します。以降の [npm 自動公開](https://github.com/pkistudio/managedrules/blob/b75585e17d2d43f8e3ee515fa87e519f799f294f/docs/npm-release.md) では、公開専用ジョブが OIDC を使い、リリースと同一のパッケージを公開します。レジストリの `latest`、SHA-512 と実際のダウンロード内容を照合します。

## 失敗時の復旧

- 同じコミットが `main` の先頭なら、元の実行の **Re-run failed jobs** を優先します。成果物の保持期間は7日です。別のタグ、版、チェックサムと衝突したら原因を確認します。既存のタグや公開ファイルは上書きしません。
- Pages または GitHub Release の復旧は [pages.yml](https://github.com/pkistudio/asn1radar/actions/workflows/pages.yml) の **Run workflow** で `main` を選びます。Pages のみなら `release_version` は空欄、リリースも対象なら現在の `X.Y.Z` を指定します。
- npm のみ復旧する場合は [npm-publish.yml](https://github.com/pkistudio/asn1radar/actions/workflows/npm-publish.yml) の **Run workflow** で `main` を選びます。既存の安定版を `version` に指定し、`authentication` は `trusted`、`confirmation` は `NPM_RELEASE` にします。タグを再検査し、配布済みのファイルと一致した場合だけ npm へ進みます。すでに同一の版と内容が `latest` にある場合は再公開せず検証だけ行います。
