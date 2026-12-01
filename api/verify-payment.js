const crypto = require('crypto');

/**
 * Vercel Serverless Payment & Pass Verification Endpoint
 * Reads credentials strictly from Vercel Environment Variables:
 *   - RAZORPAY_KEY_ID       (or RZP_KEY_ID)
 *   - RAZORPAY_KEY_SECRET   (or RZP_KEY_SECRET)
 *   - PASS_SIGNING_SECRET   (optional; defaults to HMAC derived from RAZORPAY_KEY_SECRET)
 *   - OWNER_VIP_KEY         (optional; private Owner VIP passcode stored only on Vercel)
 */

function getEnv(names) {
    for (const n of names) {
        if (process.env[n] && String(process.env[n]).trim()) {
            return String(process.env[n]).trim();
        }
    }
    return '';
}

function getSigningSecret(rzpSecret) {
    const custom = getEnv(['PASS_SIGNING_SECRET', 'JWT_SECRET', 'DPD_SIGNING_SECRET']);
    if (custom) return custom;
    if (rzpSecret) {
        return crypto.createHash('sha256').update('dpd_pass_hmac_' + rzpSecret).digest('hex');
    }
    return '';
}

function signPassToken(id, expiry, plan, secret) {
    const payload = `${id}.${expiry}.${plan}`;
    const sig = crypto.createHmac('sha256', secret).update(payload).digest('hex').slice(0, 32);
    return `${payload}.${sig}`;
}

function verifyPassToken(token, secret) {
    if (!token || typeof token !== 'string' || !secret) return { valid: false };
    const parts = token.split('.');
    if (parts.length !== 4) return { valid: false };
    const [id, expiryStr, plan, sig] = parts;
    const expiry = parseInt(expiryStr, 10);
    if (!id || isNaN(expiry) || Date.now() >= expiry || !sig) {
        return { valid: false, expired: !isNaN(expiry) && Date.now() >= expiry };
    }
    const expectedSig = crypto
        .createHmac('sha256', secret)
        .update(`${id}.${expiryStr}.${plan}`)
        .digest('hex')
        .slice(0, 32);
    const sigBuf = Buffer.from(sig, 'utf8');
    const expBuf = Buffer.from(expectedSig, 'utf8');
    if (sigBuf.length !== expBuf.length) return { valid: false };
    if (!crypto.timingSafeEqual(sigBuf, expBuf)) return { valid: false };
    return { valid: true, id, expiry, plan };
}

function safeEqual(a, b) {
    const bufA = Buffer.from(String(a || ''), 'utf8');
    const bufB = Buffer.from(String(b || ''), 'utf8');
    if (bufA.length === 0 || bufA.length !== bufB.length) return false;
    return crypto.timingSafeEqual(bufA, bufB);
}

module.exports = async function handler(req, res) {
    res.setHeader('Content-Type', 'application/json');
    res.setHeader('Cache-Control', 'no-store, max-age=0');

    if (req.method === 'OPTIONS') {
        return res.status(200).end();
    }
    if (req.method !== 'POST') {
        return res.status(405).json({ success: false, message: 'Method not allowed' });
    }

    let body = req.body;
    if (typeof body === 'string') {
        try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body || {};

    const rzpKeyId = getEnv(['RAZORPAY_KEY_ID', 'RZP_KEY_ID', 'NEXT_PUBLIC_RAZORPAY_KEY_ID']);
    const rzpKeySecret = getEnv(['RAZORPAY_KEY_SECRET', 'RZP_KEY_SECRET']);
    const signingSecret = getSigningSecret(rzpKeySecret);

    // 1. Token Integrity Check (prevents DevTools localStorage forgery)
    if (body.action === 'verify_token') {
        if (!signingSecret) {
            return res.status(503).json({ valid: false, message: 'Server signing secret not configured' });
        }
        const check = verifyPassToken(body.token, signingSecret);
        return res.status(200).json(check);
    }

    const rawInput = String(body.passcode || body.paymentId || body.plinkId || '').trim();
    if (!rawInput) {
        return res.status(400).json({ success: false, message: 'Payment ID or passcode is required.' });
    }

    // 2. Owner VIP Passcode Verification (stored strictly in Vercel Environment Variables)
    const ownerVipEnv = getEnv(['OWNER_VIP_KEY', 'DPD_VIP_PASSCODE', 'VIP_PASSCODE']);
    const isPaymentFormat = /^(pay|plink)_[a-zA-Z0-9_-]{8,32}$/i.test(rawInput);

    if (!isPaymentFormat) {
        if (ownerVipEnv && safeEqual(rawInput, ownerVipEnv)) {
            if (!signingSecret) {
                return res.status(500).json({ success: false, message: 'Signing secret missing in Vercel settings.' });
            }
            const days = 365;
            const expiry = Date.now() + days * 24 * 60 * 60 * 1000;
            const token = signPassToken('vip_owner', expiry, 'vip', signingSecret);
            return res.status(200).json({
                success: true,
                verified: true,
                plan: 'vip',
                days,
                expiry,
                token
            });
        }
        return res.status(401).json({
            success: false,
            message: 'Invalid Payment ID or Passcode. Razorpay Payment IDs start with "pay_".'
        });
    }

    // 3. Real Razorpay Server-to-Server API Verification
    if (!rzpKeyId || !rzpKeySecret) {
        return res.status(500).json({
            success: false,
            message: 'Razorpay environment variables are not configured on Vercel.'
        });
    }

    const authHeader = 'Basic ' + Buffer.from(`${rzpKeyId}:${rzpKeySecret}`).toString('base64');

    try {
        let verified = false;
        let verifiedId = rawInput;
        let paidPaise = 0;

        if (rawInput.toLowerCase().startsWith('plink_')) {
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payment_links/${encodeURIComponent(rawInput)}`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const rzpData = await rzpRes.json();
            if (!rzpRes.ok || rzpData.error) {
                return res.status(400).json({
                    success: false,
                    message: rzpData?.error?.description || 'Payment Link not found on Razorpay.'
                });
            }
            if (rzpData.status !== 'paid') {
                return res.status(402).json({
                    success: false,
                    message: `Payment status is "${rzpData.status}". Complete payment first.`
                });
            }
            paidPaise = Number(rzpData.amount_paid || rzpData.amount || 0);
            verified = true;
        } else {
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(rawInput)}`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const rzpData = await rzpRes.json();
            if (!rzpRes.ok || rzpData.error) {
                return res.status(400).json({
                    success: false,
                    message: rzpData?.error?.description || 'Invalid Razorpay Payment ID.'
                });
            }
            if (rzpData.status !== 'captured' && rzpData.status !== 'authorized') {
                return res.status(402).json({
                    success: false,
                    message: `Payment status is "${rzpData.status}". Please use a successful payment receipt.`
                });
            }
            paidPaise = Number(rzpData.amount || 0);
            verifiedId = rzpData.id || rawInput;
            verified = true;
        }

        if (!verified || paidPaise < 3900) {
            return res.status(402).json({
                success: false,
                message: 'Payment amount does not meet minimum plan requirement (₹39).'
            });
        }

        const isMonthly = paidPaise >= 9900;
        const finalPlan = isMonthly ? 99 : 39;
        const days = isMonthly ? 30 : 7;
        const expiry = Date.now() + days * 24 * 60 * 60 * 1000;
        const token = signPassToken(verifiedId, expiry, finalPlan, signingSecret);

        return res.status(200).json({
            success: true,
            verified: true,
            paymentId: verifiedId,
            plan: finalPlan,
            days,
            expiry,
            token
        });
    } catch (err) {
        console.error('Razorpay verification error:', err);
        return res.status(502).json({
            success: false,
            message: 'Unable to reach Razorpay verification service. Please try again.'
        });
    }
};
