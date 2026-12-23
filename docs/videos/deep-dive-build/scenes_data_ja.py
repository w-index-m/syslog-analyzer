# -*- coding: utf-8 -*-
"""パケットキャプチャ解析 深掘り動画のシーン定義（日本語版）。"""

NARRATIONS = [
    "この動画では、Syslog AIアナライザーのパケットキャプチャ解析機能を、"
    "実装済みの内容に沿って詳しく見ていきます。使うデータはすべて合成データで、実際の通信ではありません。",

    "シグネチャ検知には、daffainfo スラッシュ suricata-rules から取り込んだ、"
    "1200件を超えるルールを使っています。ペイロードをAho-Corasickという文字列索引で一度だけ走査し、"
    "候補になり得るシグネチャだけに正規表現を適用することで、全件を毎回試すより20から30倍速く検査できます。",

    "ポートスキャンや脆弱性スキャンの検知は、ユーザーエージェント文字列ではなく挙動そのものを見ています。"
    "そのため、NiktoやNucleiのような古典的なスキャナーはもちろん、"
    "StrixやCairnのようなAI自律型ペンテストエージェントが内部でNmapやNucleiを呼び出していても、"
    "同じ挙動パターンとして検知できます。",

    "単一パケットでは判断できない攻撃もあります。横展開の8つの手口、"
    "一定間隔で外部に通信し続けるC2ビーコニング、ランダムな文字列のサブドメインを大量に問い合わせる"
    "DNSトンネリング。これらはキャプチャ全体を見て初めて浮かび上がるパターンです。",

    "設定ファイルで登録したおとりホストへの通信が1回でも発生すると、ただちに重大判定になります。"
    "正規の利用者が本来アクセスするはずのない場所なので、他の検知より誤検知が少ないのが特徴です。",

    "TCPの往復時間ではなく、サーバーがリクエストを受け取ってから応答を返すまでの、"
    "アプリケーション層の処理時間を計測します。同一のTCPフロー内でリクエストとレスポンスを到着順に対応付けており、"
    "HTTPSのように中身が暗号化された通信は対象外です。",

    "クライアント側・ロードバランサー側・アプリケーションサーバー側など、複数地点で同時に取得したキャプチャがあれば、"
    "エックス・リクエスト・アイディーやトレースペアレントといったヘッダーのトレースIDを頼りに、"
    "同じ1つのリクエストをホップごとにつなぎ合わせ、どの区間が一番時間を使っているかを特定できます。",

    "ここまでのすべての検知は、送信元ホストごとに重み付きスコアとして積み上がります。"
    "単体では黒と言い切れない挙動でも、複数の兆候が同じホストに重なると、重大判定へと引き上がります。",

    "検知結果はMITRE ATT&CKのテクニックに自動的にマッピングされ、Navigator用のレイヤーファイルとして"
    "そのままエクスポートできます。希望すればAIによる日本語診断を追加することもできます。",

    "本来は侵害調査向けの検知エンジンですが、flagパターンの検出・多段エンコードの自動復元・"
    "画像のステガノグラフィ検出・ファイル抽出といった機能も備えているため、"
    "ネットワークフォレンジック系CTF問題のpcapにもそのまま使えます。",

    "ここまでの機能はすべて、1つのpcapファイルをアップロードするだけで動きます。"
    "外部ライセンスも常時接続も不要な、オフライン完結の仕組みです。ご覧いただきありがとうございました。",
]

# (title, html_body)
SCENES = [
    ("タイトル", """
      <div class="eyebrow">Syslog AI アナライザー・NetScore AI</div>
      <h1 class="big">パケットキャプチャ解析の仕組み</h1>
      <div class="sub">実装済み機能の詳解 — 合成データによるウォークスルー</div>
    """),
    ("シグネチャ検知", """
      <h1>シグネチャ検知 — 1,200件超のルール</h1>
      <div class="row">
        <div class="chip delay1">daffainfo /<br>suricata-rules</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">1,200件超の<br>シグネチャ</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip delay5">Aho-Corasick<br><span class="small">事前フィルタ</span></div>
      </div>
      <div class="counter delay6">約20〜30倍高速化</div>
      <div class="sub delay7">文字列索引で一度に候補を絞り込み、正規表現は候補だけに適用</div>
    """),
    ("挙動ベース検知", """
      <h1>挙動ベース検知はツールを問わない</h1>
      <div class="split">
        <div class="col delay1"><div class="col-label">古典的スキャナー</div>
          <div class="chip">Nikto / Nuclei</div></div>
        <div class="col delay3"><div class="col-label">AI自律ペンテスト</div>
          <div class="chip accent">Strix / Cairn</div></div>
        <div class="col delay5"><div class="col-label">大規模スキャナ</div>
          <div class="chip">zgrab2</div></div>
      </div>
      <div class="arrow down delay6">&#8595;</div>
      <div class="pill critical delay7">同一の挙動パターンとして検知（UAに依存しない）</div>
    """),
    ("複数パケットのパターン", """
      <h1>複数パケットにまたがる挙動パターン</h1>
      <div class="row">
        <div class="chip delay1">横展開 8手口<br><span class="small">PsExec / WinRM / RDP 等</span></div>
        <div class="chip accent delay3">C2ビーコニング<br><span class="small">一定間隔・SNIなし</span></div>
        <div class="chip delay5">DNSトンネリング<br><span class="small">ランダムサブドメイン+NXDOMAIN</span></div>
      </div>
      <div class="sub delay7">キャプチャ全体を見て初めて浮かび上がるパターン</div>
    """),
    ("デセプション検知", """
      <h1>デセプション（おとりホスト）検知</h1>
      <div class="row">
        <div class="chip delay1">登録済み<br>おとりIP</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">1回のアクセスだけ<br>で検知</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill critical delay5">リスクスコア +70点（重大）</div>
      </div>
      <div class="sub delay7">正規利用者が触れるはずのない場所なので、誤検知がほぼゼロ</div>
    """),
    ("HTTP応答時間", """
      <h1>HTTPアプリケーション応答時間の計測</h1>
      <div class="row">
        <div class="codebox delay1">GET /api/orders</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">TCPフロー単位で<br>FIFO対応付け</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="pill medium delay5">応答時間 1,500ms</div>
      </div>
      <div class="sub delay7">HTTPSは中身が見えないため対象外</div>
    """),
    ("E2E相関", """
      <h1>複数キャプチャ地点をまたいだE2E相関</h1>
      <div class="row">
        <div class="chip delay1">クライアント</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip delay3">LB</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip accent delay5">APサーバー</div>
        <div class="arrow delay6">&#8594;</div>
        <div class="chip delay7">DB</div>
      </div>
      <div class="codebox delay7">X-Request-Id / traceparent</div>
      <div class="pill medium delay7">最も遅いホップを特定</div>
    """),
    ("リスクスコア集約", """
      <h1>検知結果をホスト単位のリスクスコアに集約</h1>
      <div class="riskhost delay1">10.0.0.5</div>
      <div class="factor delay2">IPSシグネチャ検知 +25</div>
      <div class="factor delay3">ポートスキャン +20</div>
      <div class="factor delay4">C2ビーコニング +25</div>
      <div class="score critical delay6">合計 70点 — 重大</div>
    """),
    ("MITRE出力とAI診断", """
      <h1>MITRE ATT&CK Navigatorへの出力とAI診断</h1>
      <div class="row">
        <div class="chip delay1">検知結果</div>
        <div class="arrow delay2">&#8594;</div>
        <div class="chip accent delay3">ATT&CKテクニックへ<br>自動マッピング</div>
        <div class="arrow delay4">&#8594;</div>
        <div class="chip delay5">Navigatorレイヤー<br>(JSON)でエクスポート</div>
      </div>
      <div class="sub delay7">任意でAIによる日本語診断も追加可能</div>
    """),
    ("CTF・フォレンジック", """
      <h1>CTF・フォレンジック機能</h1>
      <div class="row">
        <div class="chip delay1">flag&#123;...&#125;<br>パターン検出</div>
        <div class="chip accent delay2">多段エンコードの<br>自動復元</div>
        <div class="chip delay4">画像<br>ステガノグラフィ検出</div>
        <div class="chip delay6">ファイル抽出</div>
      </div>
    """),
    ("まとめ", """
      <h1 class="big">すべて1つのpcapファイルから</h1>
      <div class="sub">パケット解析タブにアップロードするだけ。オフラインで完結します。</div>
    """),
]
