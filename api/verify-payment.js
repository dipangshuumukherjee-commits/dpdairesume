const crypto = require('crypto');

/**
 * Vercel Serverless Payment & Pass Verification Endpoint
 * Reads credentials strictly from Vercel Environment Variables:
 *   - RAZORPAY_KEY_ID       (or RZP_KEY_ID)
 *   - RAZORPAY_KEY_SECRET   (or RZP_KEY_SECRET)
 *   - PASS_SIGNING_SECRET   (optional; defaults to HMAC derived from RAZORPAY_KEY_SECRET)
 *   - OWNER_VIP_KEY         (optional; private Owner VIP passcode stored only on Vercel)
 *
 * Supports:
 *   1. Token integrity verification ({ action: 'verify_token', token })
 *   2. Automatic post-redirect checkout matching ({ action: 'verify_recent_checkout', plan, startedAt, email, mobile })
 *   3. Manual verification by Payment ID (pay_...), Payment Link ID (plink_...),
 *      Customer Email, 10-digit Mobile Number, or OWNER_VIP_KEY.
 *   4. True date-based expiry remembered from Razorpay's payment created_at timestamp
 *      (7 days for ₹39 Weekly, 30 days for ₹99 Monthly).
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

function normalizePhone10(raw) {
    const digits = String(raw || '').replace(/\D/g, '');
    return digits.length >= 10 ? digits.slice(-10) : '';
}

function buildPassFromPayment(paymentObj, signingSecret) {
    const paidPaise = Number(paymentObj.amount_paid || paymentObj.amount || 0);
    if (paidPaise < 3900) {
        return { ok: false, status: 402, message: 'Payment amount does not meet minimum plan requirement (₹39).' };
    }

    const isMonthly = paidPaise >= 9900;
    const finalPlan = isMonthly ? 99 : 39;
    const totalDays = isMonthly ? 30 : 7;

    // Remember exact start date from Razorpay payment timestamp
    const createdUnix = Number(paymentObj.created_at || paymentObj.updated_at || 0);
    const paidAtMs = createdUnix > 0 ? createdUnix * 1000 : Date.now();
    const expiry = paidAtMs + totalDays * 24 * 60 * 60 * 1000;

    if (Date.now() >= expiry) {
        return {
            ok: false,
            status: 402,
            message: `Your ${totalDays}-day pass from this payment has expired. Please renew for ₹39 or ₹99.`
        };
    }

    const daysRemaining = Math.max(1, Math.ceil((expiry - Date.now()) / (24 * 60 * 60 * 1000)));
    const verifiedId = paymentObj.id || 'pay_verified';
    const token = signPassToken(verifiedId, expiry, finalPlan, signingSecret);

    return {
        ok: true,
        payload: {
            success: true,
            verified: true,
            paymentId: verifiedId,
            plan: finalPlan,
            days: daysRemaining,
            totalDays,
            expiry,
            token
        }
    };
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

    if (!rzpKeyId || !rzpKeySecret || !signingSecret) {
        // Still allow OWNER_VIP_KEY even if only VIP is needed? Better require signingSecret.
        if (!body.passcode || !getEnv(['OWNER_VIP_KEY', 'DPD_VIP_PASSCODE', 'VIP_PASSCODE'])) {
            return res.status(500).json({
                success: false,
                message: 'Razorpay environment variables are not configured on Vercel.'
            });
        }
    }

    const authHeader = 'Basic ' + Buffer.from(`${rzpKeyId}:${rzpKeySecret}`).toString('base64');

    // 2. Automatic Post-Redirect Checkout Match (handles Razorpay Payment Pages returning without ?razorpay_payment_id)
    if (body.action === 'verify_recent_checkout') {
        if (!rzpKeyId || !rzpKeySecret) {
            return res.status(500).json({ success: false, message: 'Razorpay environment variables missing.' });
        }
        try {
            const startedAtMs = Number(body.startedAt || 0) || (Date.now() - 15 * 60 * 1000);
            const fromUnix = Math.max(0, Math.floor((startedAtMs - 120000) / 1000));
            const targetEmail = String(body.email || '').trim().toLowerCase();
            const targetPhone = normalizePhone10(body.mobile || '');
            const requestedPlan = Number(body.plan || 0);
            const minPaise = requestedPlan === 99 ? 9900 : 3900;

            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments?from=${fromUnix}&count=25`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const listData = await rzpRes.json();
            if (!rzpRes.ok || !Array.isArray(listData.items)) {
                return res.status(400).json({ success: false, message: 'Could not query recent Razorpay payments.' });
            }

            const validPaid = listData.items.filter(p =>
                (p.status === 'captured' || p.status === 'authorized') &&
                Number(p.amount || 0) >= 3900
            );

            // Priority A: Exact match on candidate email or 10-digit phone
            let match = null;
            if (targetEmail || targetPhone) {
                match = validPaid.find(p => {
                    const pEmail = String(p.email || '').trim().toLowerCase();
                    const pPhone = normalizePhone10(p.contact || '');
                    return (targetEmail && pEmail && pEmail === targetEmail) ||
                           (targetPhone && pPhone && pPhone === targetPhone);
                });
            }

            // Priority B: Recent captured payment matching requested plan & checkout timestamp window
            if (!match) {
                const startWindowSec = Math.floor((startedAtMs - 60000) / 1000);
                match = validPaid.find(p =>
                    Number(p.created_at || 0) >= startWindowSec &&
                    Number(p.amount || 0) >= minPaise
                ) || validPaid.find(p => Number(p.created_at || 0) >= startWindowSec);
            }

            if (!match) {
                return res.status(404).json({
                    success: false,
                    pending: true,
                    message: 'Recent payment not yet detected. Enter your Payment ID (pay_...) or Email/Phone used on Razorpay.'
                });
            }

            const result = buildPassFromPayment(match, signingSecret);
            if (!result.ok) {
                return res.status(result.status).json({ success: false, message: result.message });
            }
            return res.status(200).json(result.payload);
        } catch (err) {
            console.error('Recent checkout lookup error:', err);
            return res.status(502).json({ success: false, message: 'Error contacting Razorpay.' });
        }
    }

    const rawInput = String(body.passcode || body.paymentId || body.plinkId || '').trim();
    if (!rawInput) {
        return res.status(400).json({ success: false, message: 'Payment ID, Email, Phone, or Passcode is required.' });
    }

    // 3. Owner VIP Passcode Verification (stored strictly in Vercel Environment Variables)
    const ownerVipEnv = getEnv(['OWNER_VIP_KEY', 'DPD_VIP_PASSCODE', 'VIP_PASSCODE']);
    if (ownerVipEnv && safeEqual(rawInput, ownerVipEnv)) {
        const days = 365;
        const expiry = Date.now() + days * 24 * 60 * 60 * 1000;
        const token = signPassToken('vip_owner', expiry, 'vip', signingSecret);
        return res.status(200).json({
            success: true,
            verified: true,
            plan: 'vip',
            days,
            totalDays: days,
            expiry,
            token
        });
    }

    if (!rzpKeyId || !rzpKeySecret) {
        return res.status(500).json({
            success: false,
            message: 'Razorpay environment variables are not configured on Vercel.'
        });
    }

    const isPaymentId = /^pay_[a-zA-Z0-9_-]{8,32}$/i.test(rawInput);
    const isPlinkId = /^plink_[a-zA-Z0-9_-]{8,32}$/i.test(rawInput);
    const isEmail = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawInput);
    const phone10 = normalizePhone10(rawInput);

    try {
        // 4A. Verify exact pay_... ID
        if (isPaymentId) {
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
            const result = buildPassFromPayment(rzpData, signingSecret);
            if (!result.ok) return res.status(result.status).json({ success: false, message: result.message });
            return res.status(200).json(result.payload);
        }

        // 4B. Verify exact plink_... ID
        if (isPlinkId) {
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
            const result = buildPassFromPayment(rzpData, signingSecret);
            if (!result.ok) return res.status(result.status).json({ success: false, message: result.message });
            return res.status(200).json(result.payload);
        }

        // 4C. Restore by Email or 10-digit Mobile Number used on Razorpay
        if (isEmail || phone10) {
            const since35Days = Math.floor((Date.now() - 35 * 24 * 60 * 60 * 1000) / 1000);
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments?from=${since35Days}&count=100`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const listData = await rzpRes.json();
            if (!rzpRes.ok || !Array.isArray(listData.items)) {
                return res.status(400).json({ success: false, message: 'Unable to look up Razorpay transactions.' });
            }

            const targetEmail = rawInput.toLowerCase();
            const matches = listData.items.filter(p => {
                if (p.status !== 'captured' && p.status !== 'authorized') return false;
                if (Number(p.amount || 0) < 3900) return false;
                if (isEmail) return String(p.email || '').trim().toLowerCase() === targetEmail;
                return normalizePhone10(p.contact || '') === phone10;
            });

            if (!matches.length) {
                return res.status(404).json({
                    success: false,
                    message: 'No active ₹39/₹99 payment found for that Email/Phone in the last 35 days. Try your "pay_..." ID.'
                });
            }

            // Use the most recent valid payment
            matches.sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0));
            const result = buildPassFromPayment(matches[0], signingSecret);
            if (!result.ok) return res.status(result.status).json({ success: false, message: result.message });
            return res.status(200).json(result.payload);
        }

        return res.status(401).json({
            success: false,
            message: 'Invalid format. Enter your Razorpay Payment ID ("pay_..."), Email, or 10-digit Phone number used at checkout.'
        });
    } catch (err) {
        console.error('Razorpay verification error:', err);
        return res.status(502).json({
            success: false,
            message: 'Unable to reach Razorpay verification service. Please try again.'
        });
    }
};
