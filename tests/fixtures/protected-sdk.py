# Test-only isolated native SDK fixture. No application configuration.
import sys,json,openai,anthropic,socket
def release():
    with socket.create_connection(('127.0.0.1',28478),timeout=2): pass
key=sys.stdin.read()
options=dict(trust_env=False,follow_redirects=False,timeout=10)
with openai.DefaultHttpxClient(**options) as oa_http, anthropic.DefaultHttpxClient(**options) as ant_http:
   for url,headers in [(sys.argv[1],{}),(sys.argv[2],{'Confidential':'required'})]:
    oa=openai.OpenAI(api_key=key,base_url=url+'/v1',http_client=oa_http,max_retries=0,default_headers=headers)
    ant=anthropic.Anthropic(api_key=key,base_url=url,http_client=ant_http,max_retries=0,default_headers=headers)
    chat=oa.chat.completions.create(model='visible',messages=[{'role':'user','content':'private input'}]); assert chat.choices[0].message.content=='private answer' and chat.choices[0].finish_reason=='length' and chat.usage.total_tokens==7
    res=oa.responses.create(model='visible',instructions='private system',input='private input'); assert res.output_text=='private answer' and res.status=='incomplete' and res.instructions=='private system'
    msg=ant.messages.create(model='visible',max_tokens=12,messages=[{'role':'user','content':[{'type':'text','text':'private '},{'type':'text','text':'input'}]}]); assert msg.content[0].text=='private answer' and msg.stop_reason=='max_tokens' and msg.usage.output_tokens==2
    messages=[{'role':'user','content':'private input'}]
    chat=oa.chat.completions.create(model='visible',messages=messages,stream=True,stream_options={'include_usage':True})
    pieces=[]; reason=None; usage=None
    for e in chat:
        if e.choices:
            c=e.choices[0]; reason=c.finish_reason or reason
            if c.delta.content:
                pieces.append(c.delta.content)
                if len(pieces)==1: release()
        if e.usage: usage=e.usage.total_tokens
    assert pieces==['서','울'] and reason=='length' and usage==7
    pieces=[]; final=None
    for e in oa.responses.create(model='visible',instructions='private system',input='private input',stream=True):
        if e.type=='response.output_text.delta':
            pieces.append(e.delta)
            if len(pieces)==1: release()
        if e.type=='response.incomplete': final=e.response
    assert pieces==['서','울'] and final.output_text=='서울' and final.instructions=='private system' and final.usage.total_tokens==7
    for limit in [12,777,779]:
        pieces=[]; events=[]; initial=None; reason=None
        for e in ant.messages.create(model='visible',max_tokens=limit,messages=messages,stream=True):
            events.append(e.type)
            if e.type=='message_start': initial=e.message.usage.input_tokens
            if e.type=='content_block_delta' and e.delta.text:
                pieces.append(e.delta.text)
                if limit==12 and len(pieces)==1: release()
            if e.type=='message_delta': reason=e.delta.stop_reason; assert e.usage.output_tokens==2
        assert events[-1]=='message_stop' and initial==5 and reason=='max_tokens' and pieces==([] if limit==777 else ['서','울'])
    pieces=[]
    try:
        for e in oa.chat.completions.create(model='visible',max_completion_tokens=778,messages=messages,stream=True):
            assert e.choices[0].finish_reason is None
            if e.choices[0].delta.content:
                pieces.append(e.choices[0].delta.content)
                if len(pieces)==1: release()
    except openai.APIError: pass
    else: raise AssertionError('truncated engine output looked successful')
    assert pieces and pieces[0]=='서'
