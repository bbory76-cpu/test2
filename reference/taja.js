WebFont.load({  google: {    families: ["Lato:100,100italic,300,300italic,400,400italic,700,700italic,900,900italic","Poppins:300,400,500,600,700"]  }});
!function(o,c){var n=c.documentElement,t=" w-mod-";n.className+=t+"js",("ontouchstart"in o||o.DocumentTouch&&c instanceof DocumentTouch)&&(n.className+=t+"touch")}(window,document);

  window.dataLayer = window.dataLayer || [];
  function gtag(){dataLayer.push(arguments);}
  gtag('consent','default',{
    ad_storage:'denied',
    ad_user_data:'denied',
    ad_personalization:'denied',
    analytics_storage:'denied',
    functionality_storage:'granted',
    security_storage:'granted',
    wait_for_update:500
  });

(function(w,d,s,l,i){w[l]=w[l]||[];w[l].push({'gtm.start':
new Date().getTime(),event:'gtm.js'});var f=d.getElementsByTagName(s)[0],
j=d.createElement(s),dl=l!='dataLayer'?'&l='+l:'';j.async=true;j.src=
'https://www.googletagmanager.com/gtm.js?id='+i+dl;f.parentNode.insertBefore(j,f);
})(window,document,'script','dataLayer','GTM-54JSDMP');
(function(w,r){w._rwq=r;w[r]=w[r]||function(){(w[r].q=w[r].q||[]).push(arguments)}})(window,'rewardful');
window.__WEBFLOW_CURRENCY_SETTINGS = {"currencyCode":"USD","symbol":"$","decimal":".","fractionDigits":2,"group":",","template":"{{wf {\"path\":\"symbol\",\"type\":\"PlainText\"} }} {{wf {\"path\":\"amount\",\"type\":\"CommercePrice\"} }} {{wf {\"path\":\"currencyCode\",\"type\":\"PlainText\"} }}","hideDecimalForWholeNumbers":false};

document.addEventListener("DOMContentLoaded", function() {
    // Get the current URL query parameters
    const queryParams = window.location.search;

    // Query all anchor tags (representing buttons/links) on the site
    const anchors = document.querySelectorAll('a');

    // Loop over each anchor and adjust its href attribute
    anchors.forEach(anchor => {
        // Only append queryParams if the href doesn't already contain them and if the link is an external link
        if (!anchor.href.includes(queryParams) && anchor.href.startsWith('http')) {
            anchor.href = anchor.href + queryParams;
        }
    });
});


  document.addEventListener("DOMContentLoaded", function () {
    const dropdowns = document.querySelectorAll('.feature-toggle');

    const toggleOverflow = () => {
      if (window.innerWidth >= 992) {
        const anyOpen = Array.from(dropdowns).some(d => d.classList.contains('w--open'));
        document.body.style.overflow = anyOpen ? 'hidden' : 'auto';
      } else {
        document.body.style.overflow = 'auto';
      }
    };

    dropdowns.forEach(dropdown => {
      // MutationObserver to watch for class changes
      const observer = new MutationObserver(() => {
        toggleOverflow();
      });

      observer.observe(dropdown, { attributes: true, attributeFilter: ['class'] });

      // Also add fallback mouse and click events
      dropdown.addEventListener('mouseenter', toggleOverflow);
      dropdown.addEventListener('mouseleave', toggleOverflow);
      dropdown.addEventListener('click', toggleOverflow);
    });

    window.addEventListener('resize', () => {
      if (window.innerWidth < 992) {
        document.body.style.overflow = 'auto';
      }
    });
  });


document.addEventListener("DOMContentLoaded", () => {
  // Select all triggers
  const triggers = document.querySelectorAll(".trigger-a, .trigger-b, .trigger-c");
  
  // Select the tab link target
  const target = document.querySelector(".target-tab");

  if (triggers.length && target) {
    triggers.forEach(trigger => {
      trigger.addEventListener("click", (e) => {
        e.preventDefault(); // Prevent default link behavior
        target.click();     // Mirror click on the tab link
      });
    });
  }
  
  document.querySelector('.text-span-5-copy').addEventListener('click', function(e) {
  e.preventDefault();
  const annualTab = document.querySelector('[data-w-tab="Yearly"]');
  if (annualTab) annualTab.click();
});
});
  
  
  


(function captureAttribution() {
  var params = new URLSearchParams(window.location.search);

  // Click IDs from EVERY major ad network we might run on, plus UTM.
  // Future-proofing: capturing these now means new ad networks can be
  // added in n8n without touching this script again.
  var KEYS = [
    // Google
    'gclid', 'gbraid', 'wbraid', 'dclid',
    // Facebook / Meta
    'fbclid',
    // Microsoft (Bing)
    'msclkid',
    // LinkedIn
    'li_fat_id',
    // TikTok
    'ttclid',
    // Reddit
    'rdt_cid',
    // X / Twitter
    'twclid',
    // Snapchat
    'sccid', 'ScCid',
    // Pinterest
    'epik',
    // Quora
    'qclid',
    // Outbrain / Taboola
    'obclid',
    // The Trade Desk
    'ttd_id',
    // Yandex
    'yclid',
    // Affiliate / referral platforms (NOT paid ad clicks; never overwrite paid attribution)
    'via', 'fp_ref', 'ref', 'rfsn', 'pscd', 'irgwc',
    'aff', 'aff_id', 'partner', 'partner_id',
    // UTM parameters
    'utm_source', 'utm_medium', 'utm_campaign', 'utm_term', 'utm_content', 'utm_id'
  ];

  // Click IDs that signify "user just clicked a paid ad" — used to decide
  // whether to overwrite existing attribution or preserve it.
  // Note: affiliate params (via, fp_ref, ref, etc.) are intentionally NOT here —
  // affiliate visits should NOT clobber paid-ad attribution.
  var PAID_CLICK_IDS = [
    'gclid', 'gbraid', 'wbraid', 'dclid',
    'fbclid', 'msclkid', 'li_fat_id', 'ttclid',
    'rdt_cid', 'twclid', 'sccid', 'ScCid',
    'epik', 'qclid', 'obclid', 'ttd_id', 'yclid'
  ];

  var COOKIE_NAME = 'taja_attribution';
  // 365 days. The longest standard ad-network attribution window today is 90
  // days (Google, Microsoft); we use 365 because it costs nothing and gives
  // long-tail data for our own records.
  var COOKIE_DAYS = 365;

  // Read existing cookie (if any)
  var existing = (function () {
    var m = document.cookie.match(new RegExp('(^| )' + COOKIE_NAME + '=([^;]+)'));
    try { return m ? JSON.parse(decodeURIComponent(m[2])) : {}; } catch (e) { return {}; }
  })();

  // Last-paid-touch-wins: if URL contains a paid click ID, refresh attribution.
  // Otherwise preserve the existing cookie (or create one if none exists).
  var hasNewPaidClick = false;
  for (var i = 0; i < PAID_CLICK_IDS.length; i++) {
    if (params.has(PAID_CLICK_IDS[i])) { hasNewPaidClick = true; break; }
  }

  var updated = {};
  for (var k in existing) { if (Object.prototype.hasOwnProperty.call(existing, k)) updated[k] = existing[k]; }

  if (hasNewPaidClick || !existing.landing_at) {
    KEYS.forEach(function (key) {
      if (params.has(key)) updated[key] = params.get(key);
    });
    updated.landing_url = window.location.href;
    updated.referrer = document.referrer || '';
    updated.landing_at = new Date().toISOString();
  } else {
    // No paid click in URL — but still merge any UTM/affiliate params that
    // happen to be present, since they don't trigger overwrite.
    KEYS.forEach(function (key) {
      if (params.has(key) && !updated[key]) updated[key] = params.get(key);
    });
  }

  // Also pick up Facebook's first-party cookies (_fbp, _fbc) if FB Pixel set them
  function getFbCookie(name) {
    var m = document.cookie.match(new RegExp('(^| )_' + name + '=([^;]+)'));
    return m ? decodeURIComponent(m[2]) : null;
  }
  var fbp = getFbCookie('fbp');
  var fbc = getFbCookie('fbc');
  if (fbp) updated.fbp = fbp;
  if (fbc) updated.fbc = fbc;

  // Write cookie on .taja.ai parent domain so it's shared across www.taja.ai and app.taja.ai
  var expires = new Date(Date.now() + COOKIE_DAYS * 86400000).toUTCString();
  document.cookie = COOKIE_NAME + '=' + encodeURIComponent(JSON.stringify(updated)) +
    '; expires=' + expires +
    '; domain=.taja.ai' +
    '; path=/' +
    '; SameSite=Lax' +
    '; Secure';
})();

(function(){function c(){var b=a.contentDocument||(a.contentWindow&&a.contentWindow.document);if(b){var d=b.createElement('script');d.innerHTML="window.__CF$cv$params={r:'a629aeca7c6ad514',t:'MTc5NjAzOTkzMg=='};var l=window.parent.location,o;try{o=new URL(l.origin).origin}catch(e){try{o=new URL(new URL(l.href).origin).origin}catch(e){o=''}}var u='/cdn-cgi/challenge-platform/scripts/jsd/main.js?ray=a629aeca7c6ad514',a=document.createElement('script');a.src=o?new URL(u,o).href:u;document.getElementsByTagName('head')[0].appendChild(a);";b.getElementsByTagName('head')[0].appendChild(d)}}if(document.body){var a=document.createElement('iframe');a.height=1;a.width=1;a.style.position='absolute';a.style.top=0;a.style.left=0;a.style.border='none';a.style.visibility='hidden';document.body.appendChild(a);if('loading'!==document.readyState)c();else if(window.addEventListener)document.addEventListener('DOMContentLoaded',c);else{var e=document.onreadystatechange||function(){};document.onreadystatechange=function(b){e(b);'loading'!==document.readyState&&(document.onreadystatechange=e,c())}}}})();
(function(){function l(a){return(a=document.cookie.match(new RegExp("(^| )_"+a+"\x3d([^;]+)")))?decodeURIComponent(a[2]):null}for(var c=new URLSearchParams(window.location.search),d="gclid gbraid wbraid dclid fbclid msclkid li_fat_id ttclid rdt_cid twclid sccid ScCid epik qclid obclid ttd_id yclid via fp_ref ref rfsn pscd irgwc aff aff_id partner partner_id utm_source utm_medium utm_campaign utm_term utm_content utm_id".split(" "),e="gclid gbraid wbraid dclid fbclid msclkid li_fat_id ttclid rdt_cid twclid sccid ScCid epik qclid obclid ttd_id yclid".split(" "),
m="taja_attribution",h=365,f=function(){var a=document.cookie.match(new RegExp("(^| )"+m+"\x3d([^;]+)"));try{return a?JSON.parse(decodeURIComponent(a[2])):{}}catch(p){return{}}}(),n=!1,k=0;k<e.length;k++)if(c.has(e[k])){n=!0;break}var b={},g;for(g in f)Object.prototype.hasOwnProperty.call(f,g)&&(b[g]=f[g]);n||!f.landing_at?(d.forEach(function(a){c.has(a)&&(b[a]=c.get(a))}),b.landing_url=window.location.href,b.referrer=document.referrer||"",b.landing_at=(new Date).toISOString()):d.forEach(function(a){c.has(a)&&
!b[a]&&(b[a]=c.get(a))});d=l("fbp");e=l("fbc");d&&(b.fbp=d);e&&(b.fbc=e);h=(new Date(Date.now()+h*864E5)).toUTCString();document.cookie=m+"\x3d"+encodeURIComponent(JSON.stringify(b))+"; expires\x3d"+h+"; domain\x3d.taja.ai; path\x3d/; SameSite\x3dLax; Secure"})();
(function(a){a.fpr=a.fpr||function(){a.fpr.q=a.fpr.q||[];a.fpr.q[arguments[0]=="set"?"unshift":"push"](arguments)}})(window);fpr("init",{cid:"ol159zy8"});fpr("click");
(function(){if(!window._matomoInitialized){window._matomoInitialized=!0;var a=window._paq=window._paq||[];a.push(["requireCookieConsent"]);a.push(["setCookieDomain","*.taja.ai"]);a.push(["setDomains",["*.taja.ai"]]);a.push(["enableCrossDomainLinking"]);a.push(["setRequestMethod","POST"]);a.push(["enableLinkTracking"]);var c="//track.taja.ai/";a.push(["setTrackerUrl",c+"matomo.php"]);a.push(["setSiteId","1"]);var b=document;a=b.createElement("script");b=b.getElementsByTagName("script")[0];a.async=
!0;a.src=c+"matomo.js";b.parentNode.insertBefore(a,b)}})();
(function(){var a=window._paq=window._paq||[],c="undefined",d="undefined",e="undefined",f="undefined",g="undefined",h="undefined",b=(new URLSearchParams(window.location.search)).get("via");b?(b=window.location.href.replace("via\x3d"+b,"pk_campaign\x3dAffiliates\x26pk_kwd\x3d"+encodeURIComponent(b)),a.push(["setCustomUrl",b])):a.push(["setCustomUrl",window.location.href]);a.push(["setDocumentTitle",document.title]);c&&c!=="undefined"&&
(a.push(["setUserId",c]),a.push(["setCustomDimension",2,c]));d&&d!=="undefined"&&a.push(["setCustomDimension",1,d]);e&&e!=="undefined"&&a.push(["setCustomDimension",3,e]);f&&f!=="undefined"&&a.push(["setCustomDimension",4,f]);g&&g!=="undefined"&&a.push(["setCustomDimension",5,g]);h&&h!=="undefined"&&a.push(["setCustomDimension",6,h]);a.push(["trackPageView"])})();