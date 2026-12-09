# MEP,SFA 営業支援ツール

R CREW 向けのインセンティブシミュレーション・資料ダウンロード・披露宴（ナレッジ共有）ツール。
GitHub Pages で公開しています。

## PINロックのしくみ

- 公開している `index.html` には、ツール本体が **PINで暗号化された状態**（AES-256-GCM / PBKDF2-SHA256 60万回）で入っています。
- 正しいPINを入力したときだけブラウザ内で復号されて表示されます。リポジトリを見ても中身は読めません。
- 「この端末で記憶する」にチェックすると、次回からPIN入力を省略できます。ページ下部の「🔒 ロックする」で解除できます。

## ファイル構成

| ファイル | 内容 |
|---|---|
| `index.html` | 公開ページ（ロック画面＋暗号化済みの中身）。**ビルドで生成** |
| `lock-template.html` | ロック画面のテンプレート |
| `build.mjs` | 暗号化／復号スクリプト（Node.js 18以上） |
| `src/app.html` | ツール本体の平文。**Gitには含めない**（`.gitignore`） |

## 中身を編集する手順

```bash
PIN=xxxxxxxx DOCS_PIN=xxxx node build.mjs decrypt   # index.html → src/app.html を取り出す
# src/app.html を編集
PIN=xxxxxxxx DOCS_PIN=xxxx node build.mjs encrypt   # src/app.html → index.html を作り直す
git add index.html version.json && git commit -m "更新内容" && git push
```

「資料ダウンロード」の一覧は、さらに `DOCS_PIN`（資料用のコード）で暗号化しています。`DOCS_PIN` なしで decrypt すると資料一覧は暗号化されたまま取り出されます（そのまま encrypt しても壊れません）。

`NOTE="更新内容"` を付けて encrypt すると、開いている画面に「🔔 新しいバージョンがあります：更新内容」と出ます（`version.json` を1分ごとに確認）。

PINを変えるときは、`decrypt` を旧PINで、`encrypt` を新PINで実行します。

## 移行元

Macaly（https://ttq1xeivf182ksekw7sa1kr9.macaly.app）から 2026-10-17 に移行。

## シフト作成タブ（2026-10 追加）

- データは Supabase に保存（`supabase/schema.sql`）。ブラウザからはテーブルを直接読めず、ログイン付きの関数だけを呼べる設計。
- 役割：全体管理者（カレンダー・店舗の追加）／店長（店舗設定・スタッフ・自動作成・確定）／社員（希望入力）。
- 自動作成・チェックのロジックは `src/app.html` 内の `ShiftEngine`（ブラウザ内で計算）。
- DBの関数を変えたときは、`supabase/schema.sql` を Supabase の SQL Editor で再実行する（何度実行してもデータは消えない）。

## 個人アカウント・マイタスク（2026-12 追加）

- 「✅ マイタスク」タブで、IDとパスワードの個人アカウントを作れる（シフトと関係ない人も可）。一度ログインすると180日ログインしたまま。
- タスクは本人だけが読み書きできる（`task_*` 関数）。全体管理者は一覧・パスワード再設定・削除のみ（中身は見えない）。
- アカウントを店舗とつなぐ（`user_link_store`）と、シフト作成に自動で入れる（`user_store_session`）。社員は自分の名前も紐づく。
- 画面のソース：`account-ui.js` / `account-ui.css`（`src/app.html` の `acctUiSrc` / `acctCss`）。
