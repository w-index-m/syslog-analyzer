# -*- coding: utf-8 -*-
"""パケットキャプチャ解析 深掘り動画のシーン定義（日本語版）。

ナレーションは 1 文ごとのリスト。文ごとに音声を作り、同じ文を字幕にも使う。
SPEAK は字幕の表記を、読み上げ用の書き方に置き換える表。
"""

SPEAK = [
    ("Syslog AIアナライザー", "シスログ エーアイ アナライザー"), ("Suricata", "スリカタ"), ("Snort", "スノート"),
    ("SQL", "エスキューエル"), ("TCP", "ティーシーピー"), ("HTTPS", "エイチティーティーピーエス"),
    ("HTTP", "エイチティーティーピー"), ("Nmap", "エヌマップ"), ("AIエージェント", "エーアイエージェント"),
    ("AI", "エーアイ"), ("zgrab2", "ジーグラブツー"), ("PsExec", "ピーエスエグゼック"), ("WinRM", "ウィンアールエム"),
    ("RDP", "アールディーピー"), ("C2", "シーツー"), ("DNS", "ディーエヌエス"), ("ID", "アイディー"),
    ("MITRE ATT&CK", "マイターアタック"), ("Navigator", "ナビゲーター"), ("MCP", "エムシーピー"),
    ("CTF", "シーティーエフ"), ("flag", "フラグ"), ("誤検知", "ごけんち"), ("pcap", "ピーキャップ"), ("X-Request-Id", "エックスリクエストアイディー"),
]

NARRATIONS = [
    ["この動画では、Syslog AIアナライザーがパケットキャプチャをどう調べるのかを、順番に見ていきます。",
     "画面の通信はすべて、説明用に作ったものです。"],

    ["まず、シグネチャ検知です。通信の中身を、既知の攻撃パターンと照合します。",
     "組み込みのシグネチャは47件で、SnortやSuricataのルールも追加で取り込めます。",
     "TCPのデータはつないでから照合するので、攻撃の文字列が2つのパケットに分かれていても見つけられます。"],

    ["次は、ポートスキャンです。60秒以内に8個以上のポートを試し、その半分以上でデータのやり取りがなければ、スキャンを疑います。",
     "見ているのはツールの名前ではなく、動きです。",
     "人が動かしたNmapでも、AIエージェントが呼び出したNmapでも、同じ動きなら同じように見つかります。",
     "zgrab2のように、1つのポートで多くの相手を調べる動きは、別の判定で拾います。"],

    ["1つのパケットだけでは判断できない攻撃もあります。",
     "PsExecやWinRM、RDPなどを使った、社内での横展開。",
     "一定の間隔で外部に接続し続ける、C2ビーコン。",
     "ランダムな長い名前を大量に問い合わせる、DNSトンネリング。",
     "これらは、キャプチャ全体を見て判定します。"],

    ["おとりホストも使えます。普段は誰も使わないアドレスを、あらかじめ登録しておきます。",
     "そこへ一度でも接続した端末には、70点が付き、重大と判定されます。",
     "ただし、社内の監視ツールなどが触れることもあるので、接続元は必ず確認してください。"],

    ["HTTPの応答時間も測れます。リクエストを見てから、レスポンスを見るまでの時間です。",
     "この時間には、キャプチャした場所からサーバーまでの往復も含まれます。",
     "同じ通信でも、サーバー側で取れば50ミリ秒、クライアント側で取れば250ミリ秒、ということが起こります。",
     "サーバーの処理時間に近いのは、サーバー側で取ったときだけです。HTTPSは中身が見えないので、対象外です。"],

    ["複数の場所で同時にキャプチャすれば、1つのリクエストを追いかけられます。",
     "手がかりは、X-Request-IdのようなトレースIDです。このヘッダーが転送されていない環境では、つなげられません。",
     "外側の時間には内側の時間も含まれるので、見るのは隣どうしの差です。",
     "この例では、480ミリ秒のうち440ミリ秒を、アプリサーバーが使っています。"],

    ["見つかった兆候は、送信元のホストごとに点数として足していきます。",
     "シグネチャの一致で25点、ポートスキャンで20点、C2ビーコンで25点。合計70点で、重大です。",
     "1つ1つは弱い兆候でも、重なれば優先して調べる理由になります。"],

    ["結果の画面では、考えられるリスクが、至急、要対応、確認の順に並びます。",
     "それぞれに、根拠と、次にすることが付きます。",
     "検知結果はMITRE ATT&CKの手法に対応づけて、Navigator用のファイルにも書き出せます。"],

    ["CTFのネットワーク問題にも使えます。",
     "flagの検出、何重にもかけられたエンコードの復元、画像に隠されたデータの検出、ファイルの抽出ができます。"],

    ["基本の解析は、pcapファイルを1つアップロードするだけで始められます。",
     "検知はルールと統計で動くので、AIによる診断は、使いたいときだけで大丈夫です。",
     "検知は経験則です。誤検知も、見逃しもあります。最後は必ず、元のパケットで確かめてください。",
     "ご覧いただき、ありがとうございました。"],
]

# (チャプター名, html_body)
SCENES = [
    ("はじめに", """
      <div class="eyebrow">Syslog AI アナライザー・NetScore AI</div>
      <h1 class="big">パケットキャプチャ解析の仕組み</h1>
      <div class="sub">何を見て、どう判定しているのか</div>
      <div class="note delay3">画面の通信はすべて説明用の合成データです</div>
    """),
    ("シグネチャ検知", """
      <h1>シグネチャ検知 — 中身を照合する</h1>
      <div class="row">
        <div class="chip accent delay1">組み込み<br>47件</div>
        <div class="arrow delay2">+</div>
        <div class="chip delay2">Snort / Suricata の<br>ルールを追加で取り込み</div>
      </div>
      <div class="row">
        <div class="codebox delay4">…id=1 UNION <span class="hl">SEL</span></div>
        <div class="arrow delay5">+</div>
        <div class="codebox delay5"><span class="hl">ECT</span> name FROM users</div>
      </div>
      <div class="pill critical delay6">つないでから照合 → SQLインジェクションを検知</div>
    """),
    ("ポートスキャン", """
      <h1>ポートスキャン — 名前ではなく動きを見る</h1>
      <div class="split">
        <div class="col delay1"><div class="col-label">60秒以内に</div><div class="chip accent">8個以上のポート</div></div>
        <div class="col delay2"><div class="col-label">そのうち半分以上で</div><div class="chip accent">データのやり取りなし</div></div>
      </div>
      <div class="pill medium delay3">ポートスキャンの疑い</div>
      <div class="row">
        <div class="chip delay4">人が動かした Nmap</div>
        <div class="chip delay5">AIエージェントが呼び出した Nmap</div>
      </div>
      <div class="sub delay5">同じ動きなら、同じように見つかる</div>
      <div class="note delay7">zgrab2 のような「1ポート × 多数の相手」は別の判定</div>
    """),
    ("複数パケットのパターン", """
      <h1>キャプチャ全体を見て分かるもの</h1>
      <div class="row">
        <div class="chip delay2">横展開 8手口<br><span class="small">PsExec / WinRM / RDP など</span></div>
        <div class="chip accent delay4">C2ビーコン<br><span class="small">一定の間隔で外部へ接続</span></div>
        <div class="chip delay5">DNSトンネリング<br><span class="small">ランダムで長い名前を大量に</span></div>
      </div>
      <div class="sub delay7">1つのパケットだけでは判断できない</div>
    """),
    ("おとりホスト", """
      <h1>おとりホスト（デセプション）</h1>
      <div class="row">
        <div class="chip delay1">誰も使わない<br>アドレスを登録</div>
        <div class="arrow delay3">&#8594;</div>
        <div class="chip accent delay3">一度でも<br>接続したら</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay4">+70点（重大）</div>
      </div>
      <div class="note delay6">監視ツールなどが触れることもあるので、接続元を確認</div>
    """),
    ("HTTP応答時間", """
      <h1>HTTPの応答時間 — 取る場所で変わる</h1>
      <div class="split">
        <div class="col delay3"><div class="col-label">サーバー側で取る</div>
          <div class="chip accent">50 ms</div><div class="small">ほぼ処理時間</div></div>
        <div class="col delay4"><div class="col-label">クライアント側で取る</div>
          <div class="chip">250 ms</div><div class="small">処理 50 + 往復 200</div></div>
      </div>
      <div class="sub delay5">サーバーの処理時間に近いのは、サーバー側で取ったときだけ</div>
      <div class="note delay7">HTTPS は中身が見えないため対象外</div>
    """),
    ("複数地点の突き合わせ", """
      <h1>1つのリクエストを、複数の地点で追う</h1>
      <div class="codebox delay2">X-Request-Id: req-1001</div>
      <div class="split">
        <div class="col delay3"><div class="col-label">クライアント側</div><div class="chip">480 ms</div></div>
        <div class="col delay3"><div class="col-label">ロードバランサー</div><div class="chip">450 ms</div></div>
        <div class="col delay3"><div class="col-label">アプリサーバー</div><div class="chip accent">440 ms</div></div>
      </div>
      <div class="pill medium delay6">隣どうしの差は 30 / 10 ms → 時間の大半はアプリサーバー</div>
      <div class="note delay7">トレースIDの転送が前提・MCPツールとして利用</div>
    """),
    ("リスクスコア", """
      <h1>ホストごとに点数を足す</h1>
      <div class="riskhost delay1 anim">10.0.0.5</div>
      <div class="factor delay3 anim">シグネチャの一致 +25</div>
      <div class="factor delay4 anim">ポートスキャン +20</div>
      <div class="factor delay4 anim">C2ビーコン +25</div>
      <div class="score critical delay5 anim">合計 70点 — 重大</div>
      <div class="sub delay7">弱い兆候も、重なれば優先して調べる理由になる</div>
    """),
    ("結果の見え方", """
      <h1>考えられるリスクと、次にすること</h1>
      <div class="row">
        <div class="pill critical delay1">至急</div>
        <div class="pill medium delay2">要対応</div>
        <div class="pill info delay3">確認</div>
      </div>
      <div class="row">
        <div class="chip delay4">根拠</div>
        <div class="chip accent delay4">次にすること</div>
      </div>
      <div class="sub delay6">MITRE ATT&amp;CK Navigator 用の JSON も書き出せる</div>
    """),
    ("CTFでの利用", """
      <h1>CTFのネットワーク問題にも</h1>
      <div class="row">
        <div class="chip delay2">flag&#123;…&#125;<br>の検出</div>
        <div class="chip accent delay3">多段エンコード<br>の復元</div>
        <div class="chip delay5">画像に隠された<br>データの検出</div>
        <div class="chip delay6">ファイルの<br>抽出</div>
      </div>
    """),
    ("まとめ", """
      <h1 class="big">pcapファイル1つから</h1>
      <div class="row">
        <div class="chip delay2">検知は<br>ルールと統計</div>
        <div class="chip delay3">AIの診断は<br>使いたいときだけ</div>
      </div>
      <div class="pill medium delay4">誤検知も見逃しもあります。最後は元のパケットで確認を</div>
      <div class="sub delay6">github.com/w-index-m/syslog-analyzer</div>
    """),
]
