const errorTemplate = `
<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta charset="utf-8">
</head>
<body style="margin: 20px">
<h3>Driver's license demo</h3>
<h3>{{errorString}}</h3>
</body>
</html>
`;

let responseTemplate = `

<!DOCTYPE html>
<html>
<head>
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<meta charset="utf-8">
</head>
<body style="margin: 20px">
<h3>Driver's license demo</h3>

<h1>Consent to present credential</h1>

<div id="consent"></div>

<form id="form" method="post" action="{{callbackEndpoint}}">
<input type="hidden" name="sessionId" id="sessionId">
<input type="hidden" name="r_hex" id="r_hex">
<input type="hidden" name="s_hex" id="s_hex">
<input type="hidden" name="cert_hex" id="cert_hex">
<input type="hidden" name="chain_hex" id="chain_hex">
<input type="button" id="yesButton" value="Yes">
&nbsp; &nbsp;
<input type="button" id="cancelButton" value="Cancel" onclick="location.href='/consent-denied.html'">
</form>

<script type="module">

import {
    pjclHex2BitArray,
    pjclHex2BigInt,
    pjclBigInt2Hex,
    pjclCurve_P256,
    pjclECDSASignMsg
} from "/pjcl.js";
import {
    jsonUtilsObject2String_four_spaces,
    jsonUtilsObject2BitArray,
    jsonUtilsHex2Object,
    jsonUtilsObject2Hex
} from "/json-utils.js";

const credType = "{{credType}}";
let attrs_hex, attrs_object;
if (credType == "selectiveDisclosure") {
    attrs_hex = "{{attrs_hex}}";
    if (attrs_hex == "") {
        attrs_object = [];
    }
    else {
        attrs_object = jsonUtilsHex2Object(attrs_hex);  
    };
};

const privKey_d_hex = localStorage["privKey_d_hex"];
if (!privKey_d_hex) {
    location.href = '/error-private-key-not-found.html';
};

const toBeSigned_object = {
    challenge_hex: "{{challenge_hex}}",
    callbackEndpoint: "{{callbackEndpoint}}"
};
const toBeSigned = jsonUtilsObject2BitArray(toBeSigned_object);
const privKey_d = pjclHex2BigInt(privKey_d_hex);
const signature = pjclECDSASignMsg(localStorage,pjclCurve_P256,privKey_d,toBeSigned);
const r_hex = pjclBigInt2Hex(signature.r);
const s_hex = pjclBigInt2Hex(signature.s);

let cert_hex;
let chain_hex;
if (credType == "fullDisclosure") {
    cert_hex = localStorage["cert_hex"];
    chain_hex = localStorage["chain_hex"];
}
else { // selectiveDisclosure
    cert_hex = localStorage["sdCert_hex"];
    chain_hex = localStorage["sdChain_hex"];
};
if (!cert_hex) {
    location.href = '/error-certificate-not-found.html';
};
if (!chain_hex) {
    location.href = '/error-chain-not-found.html';
};

const consent_elt = document.getElementById("consent");

if (credType == "fullDisclosure") {
    consent_elt.innerHTML =
        "<p>Do you agree to present your digital driver's license credential " +
        "to the relying party {{domainDesignation}}?  </p>";
}
else if (attrs_hex == "") {
    consent_elt.innerHTML =
        "<p>Do you agree to present your digital driver's license credential " +
        "to the relying party {{domainDesignation}}, without disclosing any attributes?  </p>";
}
else {
    let wantedAttrs_object = {};
    // removing unwanted attributes from the certificate
    const cert_object = jsonUtilsHex2Object(cert_hex);
    cert_object.saltedAttributesWithDigests.forEach(saltedAttributeWithDigest => {
        if (!attrs_object.includes(saltedAttributeWithDigest.saltedAttribute.name)) {
            delete saltedAttributeWithDigest.saltedAttribute;
        }
        else {
            const wantedAttrName = saltedAttributeWithDigest.saltedAttribute.name;
            const wantedAttrValue = saltedAttributeWithDigest.saltedAttribute.value;
            wantedAttrs_object[wantedAttrName] = wantedAttrValue;
    }});
    // unwanted attributes have been removed from cert_object
    // and remaining attributes have been added to wantedAttrs_object
    cert_hex = jsonUtilsObject2Hex(cert_object); // cert_hex now reflects the cert_object mutation
    if (Object.keys(wantedAttrs_object).length === 0) {
        consent_elt.innerHTML =
            "<p>Do you agree to present your digital driver's license credential " +
            "to the relying party {{domainDesignation}}, without disclosing any attributes?  </p>";
    }
    else {
        const wantedAttrs_string_four_spaces = jsonUtilsObject2String_four_spaces(wantedAttrs_object);
` +
        "const wantedAttr_without_the_curly_brackets = wantedAttrs_string_four_spaces.replace(/^{\\n|\\n}$/g, '');" +
`
        consent_elt.innerHTML =
            "<p>The relying party {{domainDesignation}} " +
            "has asked for the following attributes of your driver's license credential:</p>" +
            "<p><pre>" +
            wantedAttr_without_the_curly_brackets +
            "</pre></p>" +
            "<p>Do you want to present the credential with these attributes?</p>";
    };
};

document.getElementById("sessionId").value = "{{sessionId}}";
document.getElementById("r_hex").value = r_hex;
document.getElementById("s_hex").value = s_hex;
document.getElementById("cert_hex").value = cert_hex;
document.getElementById("chain_hex").value = chain_hex;

document.addEventListener('DOMContentLoaded', function() {
  const form = document.getElementById('form');
  const yesButton = document.getElementById('yesButton');
  yesButton.addEventListener('click', function() {
    form.submit();
  });
});

</script>

</body>
</html>
`;

const addResourcesToCache = async (resources) => {
    const cache = await caches.open("v1");
    await cache.addAll(resources);
};
self.addEventListener("install", (event) => {
    event.waitUntil(
        addResourcesToCache([
	    "/favicon.ico",
            "/pjcl.js",
	    "/json-utils.js",
	    "/error-private-key-not-found.html",
	    "/error-certificate-not-found.html",
	    "/error-chain-not-found.html",
	    "/consent-denied.html"
        ]),
    );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(clients.claim());
});

self.addEventListener('fetch', (event) => {
    const request = event.request;
    const method = request.method;
    if (method == 'GET') {
	event.respondWith(caches.match(event.request));
    }
    else {
	let responseContent;
	event.respondWith((async () => {
	    try {
		const origin = request.headers.get('Origin');
		if (origin == null) {
		    const errorString =
			  "Unexpected request received by the service worker for v5-ci.pomcor.com: " +
                          "null origin";
		    responseContent = errorTemplate.replace(/\{\{errorString\}\}/, errorString)			
		}
		else {
		    const contentType = request.headers.get('Content-Type');
		    if (method == 'POST' && contentType == 'application/x-www-form-urlencoded') {
			const body = await event.request.text();
			const params = new URLSearchParams(body);
			const callbackEndpoint = params.get('callbackEndpoint');
			const callbackURL = new URL(callbackEndpoint);
			const hostname = callbackURL.hostname;
			const originURL = new URL(origin);
			const originHostname = originURL.hostname;
			if (originHostname != hostname) {
			    const errorString =
				  "Unexpected request received by the service worker for v5-ci.pomcor.com: " +
				  "origin different from callback hostname";
			    responseContent = errorTemplate.replace(/\{\{errorString\}\}/, errorString)			
			}
			else {
			    const url = `https://v5-data-registry.pomcor.com/domain-designation?hostname=${hostname}`;
			    const response = await fetch(url);
			    const domainDesignation = await response.text();
			    const sessionId = params.get('sessionId');
			    const credType = params.get('credType');
			    let attrs_hex;
			    if (credType == "selectiveDisclosure") {
				attrs_hex = params.get('attrs_hex');
			    }
			    const challenge_hex = params.get('challenge_hex');
			    responseContent = responseTemplate
				.replace(/\{\{domainDesignation\}\}/g, domainDesignation)
				.replace(/\{\{sessionId\}\}/g, sessionId)
				.replace(/\{\{credType\}\}/g, credType)
				.replace(/\{\{challenge_hex\}\}/g, challenge_hex)
				.replace(/\{\{callbackEndpoint\}\}/g, callbackEndpoint);
			    if (credType == "selectiveDisclosure") {
				responseContent = responseContent
				    .replace(/\{\{attrs_hex\}\}/g, attrs_hex);
			    };
			}
		    }
		    else {
			const errorString =
			      "Unexpected request received by the service worker for v5-ci.pomcor.com: " +
			      "unrecognized request format";
			responseContent = errorTemplate.replace(/\{\{errorString\}\}/, errorString)			
		    }
		}
		return new Response(
		    responseContent,
		    { status: 200, headers: {
			'Content-Type': 'text/html',
			'access-control-allow-origin': '*'
		    }});
	    } catch (error) {
		return new Response('Error parsing request intercepted by the service worker', { status: 500 });
	    }
	})());
    }
});
