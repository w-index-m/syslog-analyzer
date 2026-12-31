# -*- coding: utf-8 -*-
"""syslog から攻撃を見つける動画のシーン定義（日本語版）。数字は syslog_story.py で確かめたもの。"""

SPEAK = [
    ("Syslog AIアナライザー", "シスログ エーアイ アナライザー"), ("syslog", "シスログ"), ("IPアドレス", "アイピーアドレス"),
    ("FortiGate", "フォーティゲート"), ("Palo Alto", "パロアルト"), ("AI", "エーアイ"), ("誤検知", "ごけんち"),
    ("UID", "ユーアイディー"), ("60台", "ろくじゅうだい"), ("1台", "いちだい"), ("1行", "いちぎょう"), ("型", "かた"), ("並べて", "ならべて"),
]

NARRATIONS = [
    ["ネットワーク機器やサーバーは、起きたことをsyslogという短い記録に残します。",
     "この動画では、その記録から攻撃の兆候をどう見つけるのかを、順番に見ていきます。",
     "画面のログは、すべて説明用に作ったものです。"],

    ["まず、分かりやすい例です。同じ相手から、12回続けてログインに失敗しています。",
     "1行だけなら、ただの打ち間違いかもしれません。続けば、総当たりを疑います。",
     "このツールは、1時間に5回以上で警告します。"],

    ["では、60個のIPアドレスから、1回ずつ失敗していたらどうでしょう。",
     "攻撃元ごとに数えると、どれも1回だけなので、警告は出ません。",
     "ところが、狙われたサーバーの側で数えると、60個の相手から失敗が集まっています。",
     "同じログでも、数え方を変えると、見えるものが変わります。",
     "逆に、1つの相手が60台を1回ずつ試す攻撃は、攻撃元の側で、試した機器の数を数えると見つかります。"],

    ["次に見るのは、失敗のあとの成功です。",
     "6回失敗した相手が、そのあとログインに成功しました。パスワードを破られた疑いがあり、すぐに確認が必要です。",
     "一方、2回打ち間違えてから成功した社員には、警告を出しません。"],

    ["ファイアウォールのログは、順番が手がかりになります。",
     "外部からの攻撃を検知しました。ただし、遮断はしていません。",
     "その2分後、狙われたサーバーが、自分から攻撃元へ接続しています。",
     "接続の記録だけを見れば、許可された普通の通信です。攻撃の記録とつなげて、初めて危険だと分かります。",
     "FortiGateとPalo Altoの形式で、同じように判定できることを確かめました。"],

    ["最後は、キーワードでは探せないログです。",
     "似たログを1つの型にまとめ、その機器で初めて出た型だけを知らせます。",
     "この例では、毎回同じ定期処理の記録が続く中に、見慣れない1行が現れました。",
     "管理者と同じ権限を持つ、新しいユーザーの作成です。重要度は、ただの情報として記録されていました。"],

    ["ただし、syslogで分かることには限りがあります。",
     "通信の中身は見えません。機器が記録しなかったことも、分かりません。",
     "侵入した相手が、記録を消すこともあります。ログは、すぐに別のサーバーへ送っておくのが安全です。"],

    ["大切なのは、1行ずつ読むことではなく、数えて、並べて、つなげることです。",
     "ここまでの判定に、AIは使っていません。ログの説明が欲しいときだけ、AIに頼めます。",
     "誤検知も、見逃しもあります。最後は必ず、元のログで確かめてください。",
     "ご覧いただき、ありがとうございました。"],
]

SCENES = [
    ("はじめに", """
      <div class="eyebrow">Syslog AI アナライザー・NetScore AI</div>
      <h1 class="big">syslogから攻撃を見つける</h1>
      <div class="sub">数えて、並べて、つなげる</div>
      <div class="note delay6">画面のログはすべて説明用の合成データです</div>
    """),
    ("続けて失敗", """
      <h1>同じ相手から、続けて失敗</h1>
      <div class="codebox delay1">sshd: <span class="hl">Failed password</span> for root from 203.0.113.50</div>
      <div class="codebox delay2">sshd: <span class="hl">Failed password</span> for root from 203.0.113.50</div>
      <div class="counter delay3">… 12回</div>
      <div class="pill medium delay5">総当たりの疑い</div>
      <div class="sub delay7">1時間に5回以上で警告</div>
    """),
    ("数え方を変える", """
      <h1>60個のIPから、1回ずつ</h1>
      <div class="split">
        <div class="col delay2"><div class="col-label">攻撃元ごとに数える</div>
          <div class="chip">198.51.100.1 … 1回<br>198.51.100.2 … 1回<br>198.51.100.3 … 1回</div>
          <div class="pill info delay3">警告なし</div></div>
        <div class="col delay4"><div class="col-label">狙われた側で数える</div>
          <div class="chip accent">web-01<br><b>60個の攻撃元から失敗</b><br>&nbsp;</div>
          <div class="pill critical delay4">分散した攻撃の疑い</div></div>
      </div>
      <div class="note delay7">1つの相手が60台を試す攻撃は、試した機器の数で見つける</div>
    """),
    ("失敗のあとの成功", """
      <h1>失敗のあとの、成功</h1>
      <div class="row">
        <div class="chip delay1">203.0.113.50<br><span class="small">6回失敗</span></div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip delay3">ログイン成功</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay4">突破された疑い</div>
      </div>
      <div class="row">
        <div class="chip delay6">社員の端末<br><span class="small">2回打ち間違い</span></div>
        <div class="arrow delay6">&#8594;</div>
        <div class="chip delay6">ログイン成功</div>
        <div class="arrow delay7">&#8594;</div>
        <div class="pill info delay7">警告なし</div>
      </div>
    """),
    ("ファイアウォールのログ", """
      <h1>2つの記録をつなげる</h1>
      <div class="row">
        <div class="chip delay2"><span class="small">10:00　攻撃を検知（遮断なし）</span><br>203.0.113.66 &#8594; 10.0.0.20</div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip accent delay3"><span class="small">10:02　許可された通信</span><br>10.0.0.20 &#8594; 203.0.113.66</div>
      </div>
      <div class="alert delay5">攻撃の検知後に、内部から攻撃元へ接続 — 至急</div>
      <div class="sub delay7">FortiGate / Palo Alto の形式で確認</div>
    """),
    ("初めて出た型", """
      <h1>その機器で、初めて出た型のログ</h1>
      <div class="codebox delay3 dim">CRON: (root) CMD (/usr/local/bin/backup.sh)</div>
      <div class="codebox delay3 dim">CRON: (root) CMD (/usr/local/bin/backup.sh)</div>
      <div class="codebox delay5">useradd: new user: name=support2, <span class="hl">UID=0</span></div>
      <div class="pill medium delay6">初めて出た型</div>
      <div class="note delay7">機器ごとに24時間・100件を学習してから判定</div>
    """),
    ("分からないこと", """
      <h1>syslogでは分からないこと</h1>
      <div class="row">
        <div class="chip delay2">通信の中身</div>
        <div class="chip delay4">記録されなかった<br>できごと</div>
        <div class="chip delay5">消された記録</div>
      </div>
      <div class="pill info delay7">ログはすぐに別のサーバーへ送る</div>
    """),
    ("まとめ", """
      <h1 class="big">数える・並べる・つなげる</h1>
      <div class="row">
        <div class="chip delay3">判定は<br>ルールと集計</div>
        <div class="chip delay4">AIの説明は<br>使いたいときだけ</div>
      </div>
      <div class="pill medium delay5">誤検知も見逃しもあります。最後は元のログで確認を</div>
      <div class="sub delay7">github.com/w-index-m/syslog-analyzer</div>
    """),
]
