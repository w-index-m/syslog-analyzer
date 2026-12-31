"""縦型ショート動画の原稿と図（日本語・英語）。  作り方: cd ../deep-dive-build && python3 build.py short-scan.ja"""


def ports(*nums):
    return '<div class="ports">' + "".join(
        f'<span style="animation-delay:{0.3 + i * 0.22:.2f}s">{p}</span>' for i, p in enumerate(nums)) + "</div>"


def bar(label, value, total, low, delay):
    return (f'<div class="bar {delay}"><p><span>{label}</span><b>{value} / {total}</b></p>'
            f'<i><i class="{"low" if low else ""}" style="width:{value / total * 100:.0f}%"></i></i></div>')


P = ports(21, 22, 23, 25, 53, 80, 443, 3389)
SHORTS = {
    "scan": {
        "ja": [
            ('<h1 class="big">スキャンは<br><b>名前</b>では<br>見つけない</h1>', ["ポートスキャンは、ツールの名前では見つけません。"]),
            (f'<h1>① 60秒以内に<br><b>8個以上</b></h1>{P}', ["このツールが見るのは、動きです。60秒以内に、8個以上のポートを試したか。"]),
            ('<h1>② 半分以上で<br><b>データなし</b></h1><div class="chip delay1">つながっても、何も送らない</div>'
             '<div class="chip delay3">断られる・返事がない</div><div class="pill medium delay5">①と② → スキャンの疑い</div>',
             ["そのうち半分以上で、データのやり取りがないか。", "2つがそろったら、スキャンを疑います。"]),
            ('<h1>同じ動きなら<br><b>同じ結果</b></h1><div class="chip delay1">人が動かした Nmap</div>'
             '<div class="chip delay3">AIエージェントが<br>動かした Nmap</div>',
             ["だから、人が動かしたNmapでも、AIエージェントが動かしたNmapでも、同じように見つかります。"]),
            ('<h1>最後は<br><b>元のパケット</b>で</h1><div class="chip delay1">監視ツールを<br>疑ってしまうことも</div>',
             ["社内の監視ツールを、間違えて疑うこともあります。最後は、元のパケットで確認してください。"]),
        ],
        "en": [
            ('<h1 class="big">Scans aren\'t<br>found by<br><b>name</b></h1>', ["You don't find a port scan by the name of the tool."]),
            (f'<h1>1. In 60 seconds<br><b>8 or more ports</b></h1>{P}', ["This tool looks at behavior. Did one host try eight or more ports within sixty seconds?"]),
            ('<h1>2. At least half<br><b>carry no data</b></h1><div class="chip delay1">Connects, says nothing</div>'
             '<div class="chip delay3">Refused, or no answer</div><div class="pill medium delay5">1 + 2 = suspected scan</div>',
             ["Did at least half of those ports carry no data?", "If both are true, it suspects a scan."]),
            ('<h1>Same behavior,<br><b>same result</b></h1><div class="chip delay1">Nmap run by a person</div>'
             '<div class="chip delay3">Nmap run by an AI agent</div>',
             ["So it makes no difference whether a person or an AI agent is running Nmap."]),
            ('<h1>Check the<br><b>original packets</b></h1><div class="chip delay1">Your monitoring tool<br>may look like a scan</div>',
             ["Your own monitoring tool can look like a scan too, so always check the original packets."]),
        ],
    },
    "split": {
        "ja": [
            ('<h1 class="big">攻撃を<br><b>2つに分けたら</b><br>見逃す？</h1>', ["攻撃の文字列を2つのパケットに分けたら、見逃してしまうのでしょうか。"]),
            ('<h1>1つずつ見ると</h1><div class="codebox delay1">id=1 UNION <span class="hl">SEL</span></div>'
             '<div class="codebox delay3"><span class="hl">ECT</span> name FROM users</div><div class="sub delay5">決め手の単語が、どちらにもない</div>',
             ["1つずつ見ると、SELと、ECT。", "決め手になる単語が、どちらにもありません。"]),
            ('<h1><b>つないでから</b><br>照合する</h1><div class="codebox delay2">UNION <span class="hl">SELECT</span> name</div>'
             '<div class="pill critical delay4">SQLインジェクションの疑い</div>',
             ["そこで、TCPのデータを順番どおりにつないでから照合します。", "これで、SQLインジェクションの疑いに気づけます。"]),
            ('<h1>ただし<br><b>暗号化</b>は別</h1><div class="chip delay1">HTTPS の中身は<br>この方法では見えない</div>',
             ["ただし、暗号化された通信の中身は、この方法では見えません。"]),
        ],
        "en": [
            ('<h1 class="big">Split an attack<br><b>in two.</b><br>Is it missed?</h1>', ["If an attack string is split across two packets, will it be missed?"]),
            ('<h1>One at a time</h1><div class="codebox delay1">id=1 UNION <span class="hl">SEL</span></div>'
             '<div class="codebox delay3"><span class="hl">ECT</span> name FROM users</div><div class="sub delay5">The key word is in neither packet</div>',
             ["Look at one packet at a time, and the key word is in neither of them."]),
            ('<h1><b>Join first,</b><br>then match</h1><div class="codebox delay2">UNION <span class="hl">SELECT</span> name</div>'
             '<div class="pill critical delay4">Suspected SQL injection</div>',
             ["So the tool joins the TCP data in order, and then looks for patterns.", "Now the SQL injection attempt stands out."]),
            ('<h1>But not<br><b>encrypted</b> traffic</h1><div class="chip delay1">HTTPS contents stay<br>hidden from this method</div>',
             ["This doesn't work on encrypted traffic, because the contents stay hidden."]),
        ],
    },
    "timing": {
        "ja": [
            ('<h1>同じ通信なのに</h1><div class="num acc anim delay1">50 ms</div><div class="num anim delay2">250 ms</div><h1 class="anim delay4">どちらも<b>正しい</b></h1>',
             ["同じ通信なのに、50ミリ秒と、250ミリ秒。どちらも正しい値です。"]),
            ('<h1><b>サーバー側</b>で取る</h1><div class="num acc anim delay1">50 ms</div><div class="sub delay3">ほぼ、サーバーの処理時間</div>',
             ["違いは、パケットを取った場所です。", "サーバー側で取ると、ほぼサーバーの処理時間が見えます。"]),
            ('<h1><b>クライアント側</b>で取る</h1><div class="num anim delay1">250 ms</div><div class="chip delay3">処理 50 + 往復 200</div>',
             ["クライアント側で取ると、往復の200ミリ秒も加わります。"]),
            ('<h1>「サーバーが遅い」<br>と言う前に</h1><div class="pill info delay2">どこで取ったパケット？</div>',
             ["サーバーが遅いと決める前に、どこで取ったパケットかを確認しましょう。"]),
        ],
        "en": [
            ('<h1>Same request</h1><div class="num acc anim delay1">50 ms</div><div class="num anim delay2">250 ms</div><h1 class="anim delay4"><b>Both are right</b></h1>',
             ["The same request took 50 milliseconds, and 250. Both are right."]),
            ('<h1>Captured at<br><b>the server</b></h1><div class="num acc anim delay1">50 ms</div><div class="sub delay3">Close to processing time</div>',
             ["The difference is where you captured the packets.", "At the server, you see roughly the processing time."]),
            ('<h1>Captured at<br><b>the client</b></h1><div class="num anim delay1">250 ms</div><div class="chip delay3">50 processing<br>+ 200 round trip</div>',
             ["At the client, you also see 200 milliseconds of round trip."]),
            ('<h1>Before you blame<br>the server</h1><div class="pill info delay2">Where was this captured?</div>',
             ["So before you blame the server, ask where the packets were captured."]),
        ],
    },
    "llm": {
        "ja": [
            ('<h1 class="big">AIに<br><b>パケット145行</b><br>を渡すと？</h1>', ["AIに、パケットの一覧を145行、そのまま渡してみました。"]),
            ('<h1>開いている<br>ポートは？</h1><div class="chip delay1">正解は <b class="acc">2個</b></div>'
             '<div class="pill critical delay3">5回中4回<br>18個以上と回答</div>',
             ["開いているポートはどれ？と、5回聞きました。", "正解は2個なのに、4回は、18個以上を開いていると答えました。"]),
            ('<h1>6つの質問 × 5回<br><b>正解の数</b></h1>' + bar("一覧をそのまま", 11, 30, True, "delay1") + bar("数えてから要約", 30, 30, False, "delay4"),
             ["6つの質問では、30回中、正解は11回。", "先にプログラムで数えて、その要約を渡すと、30回すべて正解でした。"]),
            ('<h1>数えるのは<br><b>プログラム</b></h1><h1>説明するのが<br><b>AI</b></h1>'
             '<div class="note delay4">Qwen2.5 7B・合成したpcap 1つでの結果<br>要約には、答えになる数字が入っています</div>',
             ["数えるのはプログラム、説明するのがAI。", "小さなモデル1つでの結果なので、お使いのAIでも試してみてください。"]),
        ],
        "en": [
            ('<h1 class="big">145 packets,<br>straight into<br><b>an AI</b></h1>', ["We gave an AI model a list of 145 packets."]),
            ('<h1>Which ports<br>are open?</h1><div class="chip delay1">Correct answer: <b class="acc">2</b></div>'
             '<div class="pill critical delay3">4 times out of 5<br>it listed 18 or more</div>',
             ["We asked five times which ports were open.", "The answer is two. Four times, it listed 18 or more."]),
            ('<h1>6 questions × 5 runs<br><b>Correct answers</b></h1>' + bar("Raw packet list", 11, 30, True, "delay1") + bar("Counted summary", 30, 30, False, "delay4"),
             ["Across six questions, it got 11 out of 30 right.", "When a program counted first and we gave it the summary, it got all 30."]),
            ('<h1>The program<br><b>counts</b></h1><h1>The AI<br><b>explains</b></h1>'
             '<div class="note delay4">One small model (Qwen2.5 7B), one synthetic capture.<br>The summary contained the numbers it needed.</div>',
             ["Let the program count, and let the AI explain.", "This was one small model, so try it with yours."]),
        ],
    },
}
SPEAK = {
    "ja": [("SEL", "エスイーエル"), ("ECT", "イーシーティー"), ("8個", "はっこ"), ("18個", "じゅうはっこ"), ("145行", "ひゃくよんじゅうごぎょう")],
    "en": [("145", "one hundred forty-five"), ("250", "two hundred fifty")],
}
