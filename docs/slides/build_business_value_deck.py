"""経営的メリットのスライド（2枚）を作る。デザインは pcap-syslog-capabilities.ja.pptx から引き継ぐ。

    pip install python-pptx
    python3 docs/slides/build_business_value_deck.py
"""
import copy
import re
from pathlib import Path

from pptx import Presentation
from pptx.util import Inches as I, Pt
from pptx.dml.color import RGBColor
from pptx.enum.dml import MSO_THEME_COLOR as T
from pptx.enum.shapes import MSO_SHAPE as M
from pptx.enum.text import PP_ALIGN as A, MSO_ANCHOR as V
from pptx.chart.data import CategoryChartData
from pptx.enum.chart import XL_CHART_TYPE, XL_LABEL_POSITION
from pptx.oxml.ns import qn
HERE=Path(__file__).resolve().parent
p=Presentation(HERE/'pcap-syslog-capabilities.ja.pptx')
ids=p.slides._sldIdLst
for s in list(ids): p.part.drop_rel(s.rId); ids.remove(s)
for e in p.part._element.findall('.//'+qn('p:extLst')): e.getparent().remove(e)   # old section list
L=[x for x in p.slide_layouts if x.name=='CONTENT'][0]
for s in L.shapes:
    if s.has_text_frame and 'syslog-analyzer' in s.text_frame.text: s.text_frame.paragraphs[0].runs[0].text='syslog-analyzer ・ パケット解析 × LLM の経営的メリット'
p.core_properties.title='パケット解析 × LLM の経営的メリット'; p.core_properties.subject=''; p.core_properties.author=''
def put(tf,paras,size,color=T.TEXT_1,align=A.LEFT,gap=0):
    tf.word_wrap=True
    for i,x in enumerate(paras):
        q=tf.paragraphs[0] if i==0 else tf.add_paragraph(); q.alignment=align; q.space_after=Pt(gap)
        for t,o in ([(x,{})] if isinstance(x,str) else x):
            r=q.add_run(); r.text=t; f=r.font; f.size=Pt(o.get('size',size)); f.bold=o.get('b',False); f.color.theme_color=o.get('c',color)
            r._r.get_or_add_rPr().set('lang','ja-JP')
def text(s,name,x,y,w,h,paras,size,anchor=V.TOP,**k):
    b=s.shapes.add_textbox(I(x),I(y),I(w),I(h)); b.name=name; t=b.text_frame
    t.margin_left=t.margin_right=t.margin_top=t.margin_bottom=0; t.vertical_anchor=anchor; put(t,paras,size,**k); return b
def box(s,name,x,y,w,h,fill,paras,size,shape=M.ROUNDED_RECTANGLE,anchor=V.MIDDLE,pad=.14,**k):
    b=s.shapes.add_shape(shape,I(x),I(y),I(w),I(h)); b.name=name; b.fill.solid(); b.fill.fore_color.theme_color=fill; b.line.fill.background(); b.shadow.inherit=False
    if shape==M.ROUNDED_RECTANGLE: b.adjustments[0]=.06/min(w,h)
    t=b.text_frame; t.margin_left=t.margin_right=I(pad); t.margin_top=t.margin_bottom=I(.05); t.vertical_anchor=anchor; put(t,paras,size,**k); return b
def new(title,notes):
    s=p.slides.add_slide(L)
    for ph in list(s.placeholders):
        if ph.placeholder_format.idx==100: ph.text_frame.text=title
        else: ph._element.getparent().remove(ph._element)
    for src in L.placeholders:
        if 'sldNum' in str(src._element.xml): s.shapes._spTree.append(copy.deepcopy(src._element))
    s.notes_slide.notes_text_frame.text=notes; return s

s=new('経営的メリット：専門家を待たずに初動を始められる','「専門家を減らす」道具ではなく、専門家の時間を難しい案件に回す道具です。右の列は期待できる効果で、短縮時間はまだ測っていません。測り方は次のスライドで説明します。')
rows=[('停止時間の短縮','解析できる人が来るまで進まない','遅い場所や怪しい点の見当がすぐ付く'),
('属人化の解消','特定の人に頼りきり','手順がそろい、経験の浅い人も一次対応できる'),
('専門家の有効活用','単純な確認に時間を取られる','判断が必要な案件に集中できる'),
('責任の切り分け','回線・機器・アプリの押し付け合い','パケットの事実をもとに関係会社と話せる'),
('報告の手間','技術用語の言い換えに時間がかかる','経営層や顧客向けの説明文の下書きを任せられる'),
('情報管理','外部の AI にデータを出しにくい','社内のモデルで使え、名前なども隠せる')]
g=s.shapes.add_table(7,3,I(.5),I(.98),I(9),I(3.55)); g.name='メリットの表'; t=g.table
for i,w in enumerate((1.75,3.15,4.1)): t.columns[i].width=I(w)
g._element.graphic.graphicData.tbl.tblPr.set('bandRow','0')
for r,row in enumerate([('観点','今の課題','期待できる効果')]+rows):
    t.rows[r].height=I(.37 if r==0 else .53)
    for c,x in enumerate(row):
        k=t.cell(r,c); k.vertical_anchor=V.MIDDLE; k.margin_left=k.margin_right=I(.12); k.margin_top=k.margin_bottom=I(.03); k.fill.solid()
        k.fill.fore_color.theme_color=T.TEXT_2 if r==0 else (T.ACCENT_6 if c==2 else T.BACKGROUND_2)
        put(k.text_frame,[[(x,dict(b=r==0 or c==0))]],12,color=T.BACKGROUND_1 if r==0 else (T.TEXT_2 if c==0 else T.TEXT_1))
        pr=k._tc.get_or_add_tcPr()
        ln=pr.makeelement(qn('a:lnB'),{'w':'19050'}); f=ln.makeelement(qn('a:solidFill'),{}); f.append(f.makeelement(qn('a:schemeClr'),{'val':'bg1'})); ln.append(f); pr.insert(0,ln)
text(s,'位置づけ',.5,4.72,9,.4,[[('専門家を減らす道具ではなく、専門家の時間を難しい案件に回す道具',dict(b=True,c=T.TEXT_2))]],13)

s=new('注意点と測り方：AI に丸投げせず、測ってから広げる','グラフは、同じ6つの質問を5回ずつ、合計30回聞いた結果です。小さな公開モデル（7B）1つと合成したパケット145個での実験で、実機や大きなモデルでの結果ではありません。短縮時間は未測定なので「○%削減」とは言えません。過去の障害で比べて、数字が出てから広げます。')
text(s,'見出し 注意点',.5,.95,4.3,.32,[[('知っておくこと',dict(b=True,c=T.ACCENT_2))]],14)
text(s,'グラフの題',.5,1.3,4.3,.28,['AI の正解数（30問中）'],12)
d=CategoryChartData(); d.categories=['パケット一覧を丸投げ','先にプログラムで集計']; d.add_series('正解数（30問中）',(11,30))
gf=s.shapes.add_chart(XL_CHART_TYPE.BAR_CLUSTERED,I(.4),I(1.55),I(4.4),I(1.3),d); gf.name='正解数のグラフ'; c=gf.chart
c.has_legend=False; c.has_title=False; c.font.size=Pt(12); c.font.color.theme_color=T.TEXT_1
c.value_axis.visible=False; c.value_axis.minimum_scale=0; c.value_axis.maximum_scale=33; c.value_axis.has_major_gridlines=False
c.category_axis.reverse_order=True; c.category_axis.format.line.fill.background(); c.category_axis.has_major_gridlines=False
from pptx.enum.chart import XL_TICK_MARK; c.category_axis.major_tick_mark=XL_TICK_MARK.NONE
pl=c.plots[0]; pl.gap_width=45; pl.has_data_labels=True; pl.data_labels.show_value=True; pl.data_labels.position=XL_LABEL_POSITION.OUTSIDE_END; pl.data_labels.font.size=Pt(14); pl.data_labels.font.bold=True
for i,col in enumerate((T.ACCENT_5,T.ACCENT_2)):
    q=pl.series[0].points[i].format.fill; q.solid(); q.fore_color.theme_color=col
for i,(h,b) in enumerate((('見落としはある','DNS を使った情報の持ち出しを見逃した。最後は人が判断する'),('暗号化された中身は見えない','HTTPS で分かるのは、相手・時間・量など'))):
    box(s,h,.5,2.98+i*.83,4.3,.73,T.BACKGROUND_2,[[(h,dict(b=True,c=T.TEXT_2))],[(b,dict(size=11))]],12)
text(s,'見出し 測り方',5.2,.95,4.3,.32,[[('効果の測り方',dict(b=True,c=T.ACCENT_2))]],14)
box(s,'計算式',5.2,1.32,4.3,1.5,T.TEXT_2,[[('年間の効果 ＝',dict(b=True,c=T.ACCENT_1))],'　短縮時間 × 年間件数 × 人件費','＋ 短縮した停止時間 × 1時間の損失','－ 導入と運用の費用'],12.5,color=T.BACKGROUND_1,gap=2)
for i,(h,b) in enumerate((('過去の障害を5〜10件選ぶ','結果が分かっているものを使う'),('従来の方法と比べる','所要時間と、結論の正しさを記録する'),('数字が出てから広げる','短縮時間は未測定。削減率はまだ言えない'))):
    y=2.98+i*.53
    box(s,f'手順{i+1}',5.2,y+.03,.4,.4,T.ACCENT_1,[[(str(i+1),dict(b=True))]],13,shape=M.OVAL,pad=0,align=A.CENTER)
    text(s,h,5.75,y,3.75,.48,[[(h,dict(b=True,c=T.TEXT_2))],[(b,dict(size=11))]],12,anchor=V.MIDDLE)
text(s,'まとめ',.5,4.72,9,.3,[[('数えるのはプログラム、説明するのは AI、決めるのは人',dict(b=True,c=T.TEXT_2))]],13)
text(s,'出典',.5,5.03,9,.2,['小さな公開モデル（7B）1つでの実験。グラフ：合成パケット145個、6つの質問を各5回。DNS：別の合成データで5回中0回'],10,color=T.ACCENT_5)
for part in p.part.package.iter_parts():   # 元のスライドの枚数と題名の一覧を残さない
    if part.partname=='/docProps/app.xml':
        x=re.sub(r'<(HeadingPairs|TitlesOfParts)>.*?</\1>','',part.blob.decode(),flags=re.S)
        part._blob=re.sub(r'<(Slides|Notes)>\d+<',r'<\1>2<',x).encode()
p.save(HERE/'packet-llm-business-value.ja.pptx')
