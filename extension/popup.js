const API='https://valorant.imanrep.tech';
const SSO_NAMES=['ssid','clid','csid','tdid','sub','ccid','asid'];
const $=selector=>document.querySelector(selector);
let context=null,statusData=null,refreshTimer=null;

function message(text,type='error'){$('#message').textContent=text;$('#message').className=`message ${type}`}
function cookieMap(cookies,names=null){let result={};for(let cookie of cookies){if(!names||names.includes(cookie.name))result[cookie.name]=cookie.value}return result}
async function request(path,options={}){let response=await fetch(API+path,{...options,headers:{'Content-Type':'application/json',...(options.headers||{})}});let data=await response.json().catch(()=>({}));if(!response.ok)throw new Error(data.detail||'Request failed');return data}

async function riotPage(action='status'){
  let tabs=await chrome.tabs.query({url:'https://account.riotgames.com/*'});
  if(!tabs.length)throw new Error('Open account.riotgames.com and sign in first.');
  let tab=tabs.find(item=>item.active)||tabs[tabs.length-1];
  let results=await chrome.scripting.executeScript({target:{tabId:tab.id},world:'MAIN',args:[action],func:async actionName=>{
    try{
      let csrf=document.querySelector('meta[name="csrf-token"]')?.content||document.cookie.split('; ').find(v=>v.startsWith('a12l-csrf-prod='))?.split('=').slice(1).join('=');
      if(!csrf)return{ok:false,error:'Riot account page is not signed in. Refresh it after signing in.'};
      let headers={'accept':'application/json','content-type':'application/json','csrf-token':csrf};
      let userResponse=await fetch('/api/account/v1/user',{credentials:'include',headers});
      if(!userResponse.ok)return{ok:false,error:'Riot account page is not signed in.'};
      let user=await userResponse.json();
      let factorsResponse=await fetch('/api/mfa/v2/factors',{credentials:'include',headers});
      let factors=factorsResponse.ok?await factorsResponse.json():[];
      if(actionName==='enable'){
        let response=await fetch('/api/mfa/v2/factors/riotmobile/enable',{method:'POST',credentials:'include',headers});
        let body=await response.json().catch(()=>({}));
        if(!response.ok) return{ok:false,error:body.message||`Riot rejected enrollment (${response.status})`};
        if(!body.secret)return{ok:false,error:'Riot Mobile is already enabled. Disable it on the Riot account page first.'};
        return{ok:true,csrf,user,factors,seed:body.secret};
      }
      if(actionName==='disable'){
        let response=await fetch('/api/mfa/v2/factors/riotmobile',{method:'DELETE',credentials:'include',headers});
        if(!response.ok){let body=await response.json().catch(()=>({}));return{ok:false,error:body.message||`Riot rejected removal (${response.status})`}}
        return{ok:true,csrf,user,factors};
      }
      return{ok:true,csrf,user,factors};
    }catch(error){return{ok:false,error:error.message}}
  }});
  let result=results[0]?.result;
  if(!result?.ok)throw new Error(result?.error||'Could not read the Riot account page.');
  return result;
}

async function collectContext(action='status'){
  let page=await riotPage(action);
  let authCookies=await chrome.cookies.getAll({url:'https://auth.riotgames.com/'});
  let accountCookies=await chrome.cookies.getAll({url:'https://account.riotgames.com/'});
  let sso=cookieMap(authCookies,SSO_NAMES);
  if(!sso.ssid)throw new Error('Riot login session was not found. Sign in again and refresh the account page.');
  let alias=page.user.alias||{};
  let name=alias.game_name?(alias.tag_line?`${alias.game_name}#${alias.tag_line}`:alias.game_name):(page.user.username||'Riot account');
  return{page,sso,accountCookies:cookieMap(accountCookies),puuid:page.user.puuid||page.user.sub,name};
}

function factorList(raw){return Array.isArray(raw)?raw:(raw?.factors||[])}
function hasFactor(name,status='enabled'){return factorList(context.page.factors).some(item=>item.factor===name&&item.status===status)}
async function load(){clearTimeout(refreshTimer);message('','');$('#loading').classList.remove('hidden');$('#signedOut').classList.add('hidden');$('#account').classList.add('hidden');try{context=await collectContext();let mobile=factorList(context.page.factors).some(item=>item.factor==='riotmobile'&&item.status==='enabled');statusData=await request('/api/extension/status',{method:'POST',body:JSON.stringify({sso:context.sso,riot_mobile_enabled:mobile})});if(statusData.removed_disabled)message('Riot Mobile was disabled, so the stale vault entry was removed.','success');$('#loading').classList.add('hidden');$('#account').classList.remove('hidden');$('#accountName').textContent=context.name;if(statusData.exists){$('#existing').classList.remove('hidden');$('#newAccount').classList.add('hidden');showCode(statusData)}else{$('#existing').classList.add('hidden');$('#newAccount').classList.remove('hidden');let email=hasFactor('email');if(!email){$('#eligibility').textContent='Enable email MFA on Riot before adding this account.';$('#addAccount').disabled=true}else if(mobile){$('#eligibility').textContent='Riot Mobile is already enabled but this account is not in the vault. Disable Riot Mobile on the Riot page first.';$('#addAccount').disabled=true}else{$('#eligibility').textContent='Ready to enable Riot Mobile and add this account.';$('#addAccount').disabled=false}}}catch(error){$('#loading').classList.add('hidden');$('#signedOut').classList.remove('hidden');message(error.message)}}
function showCode(data){$('#totpCode').textContent=data.code.slice(0,3)+' '+data.code.slice(3);$('#remaining').textContent=data.remaining;refreshTimer=setTimeout(load,(data.remaining+1)*1000)}

$('#openRiot').onclick=()=>chrome.tabs.create({url:'https://account.riotgames.com/'});
$('#addAccount').onclick=async()=>{let password=$('#password').value;if(password.length<3){message('Password must be at least 3 characters.');return}if(password!==$('#passwordConfirm').value){message('Passwords do not match.');return}let button=$('#addAccount');button.disabled=true;message('Enabling Riot Mobile…','');try{context=await collectContext('enable');let result=await request('/api/extension/accounts',{method:'POST',body:JSON.stringify({name:context.name,puuid:context.puuid,seed:context.page.seed,password,sso:context.sso,account_cookies:context.accountCookies,account_csrf:context.page.csrf})});message(result.warning||'Account added successfully.','success');await load()}catch(error){message(error.message)}finally{button.disabled=false}};
$('#removeAccount').onclick=()=>{$('#removeAccount').classList.add('hidden');$('#confirmRemove').classList.remove('hidden');message('Click again to disable Riot Mobile and remove this account.','')};
$('#confirmRemove').onclick=async()=>{let button=$('#confirmRemove');button.disabled=true;message('Disabling Riot Mobile…','');try{context=await collectContext('disable');await request('/api/extension/accounts/remove',{method:'POST',body:JSON.stringify({sso:context.sso})});message('Account removed successfully.','success');$('#confirmRemove').classList.add('hidden');$('#removeAccount').classList.remove('hidden');await load()}catch(error){message(error.message)}finally{button.disabled=false}};

load();
