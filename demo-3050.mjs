#!/usr/bin/env node

// import path from 'path'; // was used for debugging

import fs from 'fs'; 
import express from 'express';
import axios from 'axios';
import { engine } from 'express-handlebars';
import bodyParser from 'body-parser';
import http from 'http';
import {
    pjclHex2BitArray,
    pjclBitArray2Hex,
    pjclRBG128Instantiate,
    pjclRBG128Reseed,
    pjclRBGGen
} from 'pjcl';
import {
    jsonUtilsObject2Hex
} from "./json-utils.js";

// making pjcl.js and browser-entropy.js available to views
//
// pjcl.js must be in dot for json-utils.js until i put json-utils on npm
// but it must be put there before running the demo, rather than copying to it
//
let pjclCopiedToStatic = false;
let browserEntropyCopiedToStatic = false;
let jsonUtilsCopiedToStatic = false;
//
fs.copyFile("./node_modules/pjcl/pjcl.js", "./static/pjcl.js", function(err) {
    if (err) throw new Error(err);
    pjclCopiedToStatic = true;
});
//
fs.copyFile("./node_modules/pjcl/pjcl-with-argument-checking.js", "./static/pjcl-with-argument-checking.js", function(err) {
    if (err) throw new Error(err);
    pjclCopiedToStatic = true;
});
//
fs.copyFile("./node_modules/pjcl/browser-entropy.js", "./static/browser-entropy.js", function(err) {
    if (err) throw new Error(err);
    browserEntropyCopiedToStatic = true;
});
//
fs.copyFile("./json-utils.js", "./static/json-utils.js", function(err) {
    if (err) throw new Error(err);
    jsonUtilsCopiedToStatic = true;
});

// setting up a good source of entropy
//
const rbgStateObject = new Object();
const rbgSecurityStrength = 128;
const reseedPeriod = 604093; // a little over 10 minutes
//
function getDevRandomBits(bitLength, f) {
    const byteLength = bitLength / 8;
    const buf = Buffer.alloc(byteLength); 
    (function fillBuf(bufPos) {
        let remaining = byteLength - bufPos;
        if (remaining == 0) {
            f(buf.toString('hex'));
            return;
        }
        fs.open('/dev/random', 'r', function(err, fd) {
            if (err) throw new Error(err);
            fs.read(fd, buf, bufPos, remaining, 0, function(err, bytesRead) {
                if (err) throw new Error(err);
                bufPos += bytesRead;
                fs.close(fd, function(err) {
                    if (err) throw new Error(err);
                    fillBuf(bufPos);
                });
            });
        });
    })(0);
}
//
let rbgStateInitialized = false;
//
getDevRandomBits(rbgSecurityStrength, function(hex) {
    pjclRBG128Instantiate(rbgStateObject, pjclHex2BitArray(hex));
    rbgStateInitialized = true;            
    reseedPeriodically(reseedPeriod);
});
//
function reseedPeriodically(period) {
    setTimeout(getDevRandomBits, period, rbgSecurityStrength, function(hex) {
        pjclRBG128Reseed(rbgStateObject, pjclHex2BitArray(hex));
        reseedPeriodically(period);
    });
}

const app = express();
app.engine("handlebars", engine());
app.set("view engine", "handlebars");
app.set('views', './views');

http.createServer(app).listen(3050);
console.log("listening on port 3050");

app.use(express.static('static'));
app.use(bodyParser.urlencoded({ extended: true }));

app.use(function(req,res,next) {
    if (
	!pjclCopiedToStatic ||
        !browserEntropyCopiedToStatic ||
	!jsonUtilsCopiedToStatic ||
	!rbgStateInitialized    
    ) {
        res.status(503).send('SERVER BUSY, TRY AGAIN LATER');
    }
    else {
        next();
    }
});

app.get('/', (req, res) => {
    res.redirect(303, '/driver-home-page.html');
});

app.get('/driver-home-page.html',function(req,res) {
    res.render('driver-home-page.handlebars', {});
});

app.get('/incorrect-token.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Incorrect token"
    });
});

app.get('/invalid-csr-pubkey.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Invalid CSR public key"
    });
});

app.get('/invalid-csr-sig.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Invalid CSR signature"
    });
});

app.get('/credential-not-found.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Credential not found"
    });
});

app.get('/replication-consent-denied.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Replication consent denied"
    });
});

app.get('/retrieve-record/:retrievalToken', async (req, res) => {
    const retrievalToken = req.params.retrievalToken;
    const response = await fetch(`http://localhost:3051/find-driver-record?retrievalToken=${retrievalToken}`);
    const driverRecord_object = await response.json();
    const attributes_object = driverRecord_object.attributes;
    const attributes_hex = jsonUtilsObject2Hex(attributes_object);
    res.render("attribute-inclusion-consent.handlebars", {
	retrievalToken,
	attributes_hex
    });
});

// this picks up server entropy
//
app.post('/issuance-request-confirmation',function(req,res) {
    const retrievalToken = req.body.retrievalToken;
    const attributes_hex = req.body.attributes;
    const entropy_hex = pjclBitArray2Hex(pjclRBGGen(rbgStateObject,rbgSecurityStrength,rbgSecurityStrength));
    res.render("keypair-generation.handlebars", {
	retrievalToken,
	attributes_hex,
	entropy_hex
    });
});

// the CI edge server receives the certificate signing request from the browser following keypair generation,
// and uses the Axios JS library to forward it to the CI internal server
// and get the fd and sd certificates, and the CA and root certificate chain in response
//
app.post('/certificate-signing-request', async (req, res) => {
    const requestBody = req.body;
    const requestHeaders = req.headers;
    const targetUrl = 'http://localhost:3051/certificate-signing-request';
    const response = await axios.post(targetUrl, requestBody, {
        headers: {
	    // content-type used by the browser, i.e. application/x-www-form-urlencoded
	    'Content-Type': requestHeaders['content-type'] 
        },
    });
    const certsAndChainsAndRetrievalToken = response.data; // response sent by res.json
    if (certsAndChainsAndRetrievalToken === null) {
	res.render("message.handlebars", {
            msg: "The credential could not be created"
	});
    }
    else {
	const fdCert = certsAndChainsAndRetrievalToken.fdCert;
	const fdChain = certsAndChainsAndRetrievalToken.fdChain;
	const sdCert = certsAndChainsAndRetrievalToken.sdCert;
	const sdChain = certsAndChainsAndRetrievalToken.sdChain;

	const fdCert_hex = jsonUtilsObject2Hex(fdCert);
	const fdChain_hex = jsonUtilsObject2Hex(fdChain);
	const sdCert_hex = jsonUtilsObject2Hex(certsAndChainsAndRetrievalToken.sdCert);
	const sdChain_hex = jsonUtilsObject2Hex(certsAndChainsAndRetrievalToken.sdChain);

	// the retrieval token and the challenge are for creating the replication passkey
	// not clear why a challenge is needed for passkey creation without attestation
	//
	const retrievalToken = certsAndChainsAndRetrievalToken.retrievalToken;
	const challenge_hex = pjclBitArray2Hex(pjclRBGGen(rbgStateObject,rbgSecurityStrength,rbgSecurityStrength));

	res.render("credential-issued.handlebars", {
	    fdCert_hex,
	    fdChain_hex,
	    sdCert_hex,
	    sdChain_hex,
	    retrievalToken,
	    challenge_hex
	})
    }
});
    
app.post('/register-replication-passkey', async (req, res) => {
    const requestBody = req.body;
    const requestHeaders = req.headers;
    const targetUrl = 'http://localhost:3051/register-replication-passkey';
    const response = await axios.post(targetUrl, requestBody, {
        headers: {
	    // content-type used by the browser, i.e. application/x-www-form-urlencoded
	    'Content-Type': requestHeaders['content-type'] 
        },
    });
    const passkeyRegistrationConfirmation = response.data; // response sent by res.json
    if (passkeyRegistrationConfirmation == "done") {
	res.render("message.handlebars", {
	    msg: "A passkey has been created and registered with the credential issuer " +
                  "to enable replication to other devices."
	});
    }
    else {
	res.render("message.handlebars", {
            msg: "Credential replication could not be enabled."
	});
    }
});

/*
  credential presentation request received if not intercepted by service worker
  => credential replication
*/
app.post('/cred-request', async (req, res) => {
    const requestBody = req.body;
    const requestHeaders = req.headers;
			
    const targetUrl = 'http://localhost:3051/cred-request';
    const response = await axios.post(targetUrl, requestBody, {
        headers: {
	    // content-type used by the browser, i.e. application/x-www-form-urlencoded
	    'Content-Type': requestHeaders['content-type'] 
        },
    });
    const { domainDesignation, replSessionId, replChallenge_hex } = response.data;

    res.render("navigator-credentials-get.handlebars", {
	domainDesignation,
	replSessionId,
	replChallenge_hex
    });
});

app.post('/no-passkey-found', (req, res) => {
    const domainDesignation = req.body.domainDesignation;
    res.render("no-passkey-found.handlebars", {
	domainDesignation
    });
});

app.post('/verify-repl-passkey', async (req, res) => {
    const requestBody = req.body;
    const requestHeaders = req.headers;
    const targetUrl = 'http://localhost:3051/verify-repl-passkey';
    const response = await axios.post(targetUrl, requestBody, {
        headers: {
	    // content-type used by the browser, i.e. application/x-www-form-urlencoded
	    'Content-Type': requestHeaders['content-type'] 
        },
    });
    if (response.data.error) {
	res.render("message.handlebars", {
            msg: response.data.error
	});
	return;
    }
    const {
	retrievalToken,
	credentialAttributes,
	domainDesignation,
	credRequest
    } = response.data;
    if (response.data.noCredentialFound) {
	res.render("no-credential-found.handlebars", {
	    domainDesignation
	});
	return;
    }
    const credentialAttributes_hex = jsonUtilsObject2Hex(credentialAttributes);
    const credRequest_hex = jsonUtilsObject2Hex(credRequest);
    res.render("consent-to-issue-replica.handlebars", {
	retrievalToken,
	credentialAttributes_hex,
	domainDesignation,
	credRequest_hex
    });
});

// this picks up server entropy
//
app.post('/replication-consent-granted',function(req,res) {
    const retrievalToken = req.body.retrievalToken;
    const credentialAttributes_hex = req.body.credentialAttributes;
    const domainDesignation = req.body.domainDesignation;
    const credRequest_hex = req.body.credRequest;
    const entropy_hex = pjclBitArray2Hex(pjclRBGGen(rbgStateObject,rbgSecurityStrength,rbgSecurityStrength));
    res.render("keypair-replication.handlebars", {
	retrievalToken,
	attributes_hex: credentialAttributes_hex,
	domainDesignation,
	credRequest_hex,
	entropy_hex
    });
});

app.post('/replica-signing-request', async (req, res) => {
    const requestBody = req.body;
    const requestHeaders = req.headers;
    const targetUrl = 'http://localhost:3051/replica-signing-request';
    const response = await axios.post(targetUrl, requestBody, {
        headers: {
	    // content-type used by the browser, i.e. application/x-www-form-urlencoded
	    'Content-Type': requestHeaders['content-type'] 
        },
    });
    const {
	certsAndChainsAndRetrievalToken,
	domainDesignation,
	credRequest
    } = response.data;
    if (certsAndChainsAndRetrievalToken === null) {
	res.render("message.handlebars", {
            msg: "The replica could not be created"
	});
    }
    else {
	const fdCert = certsAndChainsAndRetrievalToken.fdCert;
	const fdChain = certsAndChainsAndRetrievalToken.fdChain;
	const sdCert = certsAndChainsAndRetrievalToken.sdCert;
	const sdChain = certsAndChainsAndRetrievalToken.sdChain;

	const fdCert_hex = jsonUtilsObject2Hex(fdCert);
	const fdChain_hex = jsonUtilsObject2Hex(fdChain);
	const sdCert_hex = jsonUtilsObject2Hex(certsAndChainsAndRetrievalToken.sdCert);
	const sdChain_hex = jsonUtilsObject2Hex(certsAndChainsAndRetrievalToken.sdChain);

	res.render("creating-and-presenting-replica.handlebars", {
	    fdCert_hex,
	    fdChain_hex,
	    sdCert_hex,
	    sdChain_hex,
	    domainDesignation,
	    sessionId: credRequest.sessionId,
	    credType: credRequest.credType,
	    attrs_hex: credRequest.attrs_hex,
	    challenge_hex: credRequest.challenge_hex,
	    callbackEndpoint: credRequest.callbackEndpoint
	});
        /* "creating-and-presenting-replica.handlebars":
           - stores the fd certificate in localStorage["cert_hex"]
             and its chain in localStorage["chain_hex"];
           - stores the sd certificate in localStorage["sdCert_hex"]
             and its chain in localStorage["chain_hex"];
           - computes:
             -- cert with wanted attributes
  	     -- wanted attributes
           - says a replica has been successfully created
           - asks for consent to present replica to RP
	     and disclose the wanted attributes
           - signs the challenge
           - sends to RP
             -- the signature
             -- the cert with wanted attrs
        */
    }
});

app.use(function(req,res) {
    res.status(404).send('NOT FOUND');
});
app.use(function(err,req,res,next) {
    console.log("Error: " + err.stack);
    res.status(500).send('INTERNAL ERROR');
});
