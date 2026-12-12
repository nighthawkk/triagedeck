import test from 'node:test';
import assert from 'node:assert/strict';
import { analyzeEmailHeaders } from '../extension/src/core/emailheader.js';

const SAMPLE_PHISH_HEADERS = `Delivered-To: victim@corp.example.com
Received: by mx.corp.example.com with ESMTPS id abc;
        Thu, 10 Dec 2026 14:10:00 +0000
Received: from mail-relay.bad-host.xyz (mail-relay.bad-host.xyz [198.51.100.77])
        by edge.corp.example.com with ESMTP id def;
        Thu, 10 Dec 2026 14:01:00 +0000
Authentication-Results: edge.corp.example.com;
        spf=fail (sender IP is 198.51.100.77) smtp.mailfrom=bounce@evil-sender.xyz;
        dkim=none;
        dmarc=fail action=quarantine header.from=microsoft-support.example.com
From: "ceo@corp.example.com" <attacker@evil-sender.xyz>
Return-Path: <bounce@spoof-bounce.xyz>
Reply-To: <collector@drop-mail.io>
Subject: Urgent Wire Transfer
Message-ID: <123@evil-sender.xyz>

Please pay immediately via https://pay.evil-sender.xyz/login`;

test('analyzeEmailHeaders unfolds headers, parses SPF/DKIM/DMARC, detects spoofing, and orders hops', () => {
  const res = analyzeEmailHeaders(SAMPLE_PHISH_HEADERS);

  assert.equal(res.auth.spf.status, 'fail');
  assert.equal(res.auth.dkim.status, 'warn'); // dkim=none maps to warn
  assert.equal(res.auth.dmarc.status, 'fail');

  // Detects SPF/DMARC fails, Return-Path mismatch, Reply-To mismatch, and Display-Name spoofing
  assert.ok(res.anomalies.some((a) => a.message.includes('SPF failed')));
  assert.ok(res.anomalies.some((a) => a.message.includes('DMARC failed')));
  assert.ok(res.anomalies.some((a) => a.message.includes('Return-Path')));
  assert.ok(res.anomalies.some((a) => a.message.includes('Reply-To')));
  assert.ok(res.anomalies.some((a) => a.message.includes('Display-name spoofing')));
  assert.ok(res.anomalies.some((a) => a.message.includes('Large relay delay')));

  // Chronological hops: Hop 1 is origin (14:01), Hop 2 is final (14:10 -> 540s delay)
  assert.equal(res.hops.length, 2);
  assert.equal(res.hops[0].hop, 1);
  assert.equal(res.hops[0].ip, '198.51.100.77');
  assert.equal(res.hops[1].hop, 2);
  assert.equal(res.hops[1].delaySec, 540);

  // Extracts IOCs cleanly
  assert.ok(res.extractedIocs.items.some((i) => i.value === '198.51.100.77'));
  assert.ok(res.extractedIocs.items.some((i) => i.value === 'https://pay.evil-sender.xyz/login'));
});
