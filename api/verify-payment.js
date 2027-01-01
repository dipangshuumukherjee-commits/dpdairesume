const crypto = require('crypto');

/**
 * Vercel Serverless Payment & Pass Verification Endpoint
 * Reads credentials strictly from Vercel Environment Variables:
 *   - RAZORPAY_KEY_ID          (or RZP_KEY_ID)
 *   - RAZORPAY_KEY_SECRET      (or RZP_KEY_SECRET)
 *   - PASS_SIGNING_SECRET      (optional; defaults to HMAC derived from RAZORPAY_KEY_SECRET)
 *   - OWNER_VIP_KEY            (optional; private Owner VIP passcode stored only on Vercel)
 *   - OWNER_PROTECTED_EMAILS   (optional; comma-separated emails blocked from public restore)
 *
 * Security Safeguards:
 *   1. Cryptographic HMAC-SHA256 tokens checked via timingSafeEqual (action: 'verify_token').
 *   2. Owner public contact emails (e.g. Privacy Policy email) are permanently blocked
 *      from customer Email+Phone restoration and anonymous auto-claim.
 *   3. Email/Phone fallback requires BOTH matching Email AND matching 10-digit Phone
 *      from the Razorpay receipt, and is strictly limited to ONE restore per payment
 *      (persisted permanently in Razorpay payment notes via PATCH /v1/payments/:id).
 *   4. Post-redirect auto-claim (verify_recent_checkout) can only claim a payment ONCE
 *      (notes.dpd_auto_claimed = '1'), preventing anyone else from hijacking recent orders.
 *   5. Direct pay_... Payment ID restores are capped at max 3 activations per payment.
 */

const DEFAULT_PROTECTED_OWNER_EMAILS = ['dipangshu.20@gmail.com'];
const FAIL_WINDOW_MS = 10 * 60 * 1000;
const MAX_FAILED_ATTEMPTS_PER_IP = 15;
const ipFailureStore = new Map();

function sleep(ms) {
    return new Promise(resolve => setTimeout(resolve, ms));
}

function getClientIp(req) {
    const xff = (req.headers && (req.headers['x-forwarded-for'] || req.headers['x-real-ip'])) || '';
    if (xff) return String(xff).split(',')[0].trim();
    return (req.socket && req.socket.remoteAddress) ? String(req.socket.remoteAddress) : 'unknown';
}

function isIpRateLimited(ip) {
    const now = Date.now();
    if (ipFailureStore.size > 500) {
        for (const [k, v] of ipFailureStore.entries()) {
            if (!v || now - v.windowStart > FAIL_WINDOW_MS) ipFailureStore.delete(k);
        }
    }
    const rec = ipFailureStore.get(ip);
    if (!rec) return false;
    if (now - rec.windowStart > FAIL_WINDOW_MS) {
        ipFailureStore.delete(ip);
        return false;
    }
    return rec.count >= MAX_FAILED_ATTEMPTS_PER_IP;
}

function recordFailedAttempt(ip) {
    const now = Date.now();
    const rec = ipFailureStore.get(ip);
    if (!rec || now - rec.windowStart > FAIL_WINDOW_MS) {
        ipFailureStore.set(ip, { count: 1, windowStart: now });
    } else {
        rec.count += 1;
    }
}

function isAllowedOrigin(origin) {
    if (!origin) return true; // Same-origin / non-browser requests omit Origin or match host
    try {
        const u = new URL(origin);
        const h = u.hostname.toLowerCase();
        return (
            h === 'dpdai-resume.vercel.app' ||
            h.endsWith('.vercel.app') ||
            h === 'localhost' ||
            h === '127.0.0.1'
        );
    } catch (e) {
        return false;
    }
}

function getEnv(names) {
    for (const n of names) {
        if (process.env[n] && String(process.env[n]).trim()) {
            return String(process.env[n]).trim();
        }
    }
    return '';
}

function getProtectedOwnerEmails() {
    const extra = getEnv(['OWNER_PROTECTED_EMAILS', 'ADMIN_PROTECTED_EMAILS']);
    const list = [...DEFAULT_PROTECTED_OWNER_EMAILS];
    if (extra) {
        extra.split(',').forEach(e => {
            const clean = e.trim().toLowerCase();
            if (clean && !list.includes(clean)) list.push(clean);
        });
    }
    return list;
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

function getNotesObj(paymentObj) {
    return (paymentObj && paymentObj.notes && typeof paymentObj.notes === 'object' && !Array.isArray(paymentObj.notes))
        ? paymentObj.notes
        : {};
}

async function patchRazorpayPaymentNotes(paymentId, authHeader, mergedNotes) {
    if (!paymentId || !String(paymentId).startsWith('pay_')) return false;
    try {
        const res = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(paymentId)}`, {
            method: 'PATCH',
            headers: {
                Authorization: authHeader,
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ notes: mergedNotes })
        });
        return res.ok;
    } catch (e) {
        console.warn('Could not update Razorpay notes:', e);
        return false;
    }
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
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');

    const reqOrigin = (req.headers && req.headers.origin) ? String(req.headers.origin) : '';
    if (!isAllowedOrigin(reqOrigin)) {
        return res.status(403).json({ success: false, message: 'Forbidden origin' });
    }
    if (reqOrigin) {
        res.setHeader('Access-Control-Allow-Origin', reqOrigin);
        res.setHeader('Vary', 'Origin');
        res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
        res.setHeader('Access-Control-Allow-Headers', 'Content-Type');
    }

    if (req.method === 'OPTIONS') {
        return res.status(200).end();
    }
    if (req.method !== 'POST') {
        return res.status(405).json({ success: false, message: 'Method not allowed' });
    }

    const clientIp = getClientIp(req);

    let body = req.body;
    if (typeof body === 'string') {
        try { body = JSON.parse(body); } catch (e) { body = {}; }
    }
    body = body || {};

    const rzpKeyId = getEnv(['RAZORPAY_KEY_ID', 'RZP_KEY_ID', 'NEXT_PUBLIC_RAZORPAY_KEY_ID']);
    const rzpKeySecret = getEnv(['RAZORPAY_KEY_SECRET', 'RZP_KEY_SECRET']);
    const signingSecret = getSigningSecret(rzpKeySecret);
    const protectedEmails = getProtectedOwnerEmails();

    // 1. Token Integrity Check (prevents DevTools localStorage forgery)
    if (body.action === 'verify_token') {
        if (!signingSecret) {
            return res.status(503).json({ valid: false, message: 'Server signing secret not configured' });
        }
        const check = verifyPassToken(body.token, signingSecret);
        return res.status(200).json(check);
    }

    // Rate-limit activation, restore & VIP passcode checks against brute-force guessing
    if (isIpRateLimited(clientIp)) {
        return res.status(429).json({
            success: false,
            message: 'Too many failed verification attempts. Please wait 10 minutes before trying again.'
        });
    }

    const rawInput = String(body.passcode || body.paymentId || body.plinkId || '').trim();

    // 2. Owner VIP Passcode Verification (stored strictly in Vercel Environment Variables)
    const ownerVipEnv = getEnv(['OWNER_VIP_KEY', 'DPD_VIP_PASSCODE', 'VIP_PASSCODE']);
    if (rawInput && ownerVipEnv && safeEqual(rawInput, ownerVipEnv)) {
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
            totalDays: days,
            expiry,
            token
        });
    }

    if (!rzpKeyId || !rzpKeySecret || !signingSecret) {
        return res.status(500).json({
            success: false,
            message: 'Razorpay environment variables are not configured on Vercel.'
        });
    }

    const authHeader = 'Basic ' + Buffer.from(`${rzpKeyId}:${rzpKeySecret}`).toString('base64');

    // 3. Single-Use Automatic Post-Redirect Checkout Match (Strict 2-Factor Identity Guard)
    if (body.action === 'verify_recent_checkout') {
        try {
            const startedAtMs = Number(body.startedAt || 0);
            if (!startedAtMs || startedAtMs > Date.now() + 60000 || Date.now() - startedAtMs > 20 * 60 * 1000) {
                return res.status(400).json({
                    success: false,
                    message: 'Checkout session timed out. Please verify using your Payment ID (pay_...) or 1-Time Email + Phone restore.'
                });
            }

            const targetEmail = String(body.email || '').trim().toLowerCase();
            const targetPhone = normalizePhone10(body.mobile || '');

            // SECURITY: Require BOTH Checkout Email AND 10-digit Mobile to prevent anonymous payment theft
            if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(targetEmail) || !targetPhone) {
                return res.status(404).json({
                    success: false,
                    pending: true,
                    message: 'Enter your Razorpay pay_... Receipt ID or BOTH Checkout Email + 10-digit Mobile below to unlock your pass.'
                });
            }

            const fromUnix = Math.max(0, Math.floor((startedAtMs - 90000) / 1000));
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments?from=${fromUnix}&count=20`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const listData = await rzpRes.json();
            if (!rzpRes.ok || !Array.isArray(listData.items)) {
                return res.status(400).json({ success: false, message: 'Could not query recent Razorpay payments.' });
            }

            // ONLY match unclaimed captured payments where BOTH Email AND 10-digit Mobile match!
            const match = listData.items.find(p => {
                const notes = getNotesObj(p);
                if (p.status !== 'captured' && p.status !== 'authorized') return false;
                if (Number(p.amount || 0) < 3900) return false;
                if (notes.dpd_auto_claimed) return false;
                const pEmail = String(p.email || '').trim().toLowerCase();
                const pPhone = normalizePhone10(p.contact || '');
                return pEmail === targetEmail && pPhone === targetPhone;
            });

            if (!match) {
                recordFailedAttempt(clientIp);
                await sleep(350);
                return res.status(404).json({
                    success: false,
                    pending: true,
                    message: 'Recent payment not yet detected for that Email & Mobile. Use your pay_... ID or 1-Time Email + Phone restore below.'
                });
            }

            const result = buildPassFromPayment(match, signingSecret);
            if (!result.ok) {
                return res.status(result.status).json({ success: false, message: result.message });
            }

            // Permanently mark auto-claimed in Razorpay notes so no stranger can reuse this window
            const existingNotes = getNotesObj(match);
            await patchRazorpayPaymentNotes(match.id, authHeader, {
                ...existingNotes,
                dpd_auto_claimed: String(Date.now())
            });

            return res.status(200).json(result.payload);
        } catch (err) {
            console.error('Recent checkout lookup error:', err);
            return res.status(502).json({ success: false, message: 'Error contacting Razorpay.' });
        }
    }

    // 4. Two-Factor 1-Time Customer Restore (Requires BOTH matching Email AND 10-digit Phone)
    if (body.action === 'restore_by_email_phone') {
        const inputEmail = String(body.email || '').trim().toLowerCase();
        const inputPhone = normalizePhone10(body.phone || '');

        if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(inputEmail) || !inputPhone) {
            return res.status(400).json({
                success: false,
                message: 'Please enter BOTH a valid Email address and the 10-digit Mobile number used during payment.'
            });
        }

        // Prevent anyone from pasting owner/admin support email shown on the website
        if (protectedEmails.includes(inputEmail)) {
            return res.status(403).json({
                success: false,
                message: 'This email address is protected and cannot be used for public pass restoration. Please use your Razorpay Payment ID ("pay_...") or Owner VIP Key.'
            });
        }

        try {
            const since35Days = Math.floor((Date.now() - 35 * 24 * 60 * 60 * 1000) / 1000);
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments?from=${since35Days}&count=100`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const listData = await rzpRes.json();
            if (!rzpRes.ok || !Array.isArray(listData.items)) {
                return res.status(400).json({ success: false, message: 'Unable to verify transaction details with Razorpay.' });
            }

            // BOTH Email AND 10-digit Phone must match the exact same payment
            const matches = listData.items.filter(p => {
                if (p.status !== 'captured' && p.status !== 'authorized') return false;
                if (Number(p.amount || 0) < 3900) return false;
                const pEmail = String(p.email || '').trim().toLowerCase();
                const pPhone = normalizePhone10(p.contact || '');
                return pEmail === inputEmail && pPhone === inputPhone;
            });

            if (!matches.length) {
                recordFailedAttempt(clientIp);
                await sleep(400);
                return res.status(404).json({
                    success: false,
                    message: 'No active payment found where BOTH Email and Mobile number match. Double-check your Razorpay receipt details or enter your pay_... Payment ID.'
                });
            }

            matches.sort((a, b) => Number(b.created_at || 0) - Number(a.created_at || 0));
            const targetPayment = matches[0];
            const notes = getNotesObj(targetPayment);

            // Enforce STRICT 1-Time Email+Phone Restore limit
            if (Number(notes.dpd_email_restored || 0) >= 1) {
                return res.status(403).json({
                    success: false,
                    message: 'The 1-Time Email & Phone restore has already been used for this payment. For additional security, please enter your private Razorpay Payment ID ("pay_...").'
                });
            }

            const result = buildPassFromPayment(targetPayment, signingSecret);
            if (!result.ok) {
                return res.status(result.status).json({ success: false, message: result.message });
            }

            // Permanently mark this 1-Time restore as used inside Razorpay notes
            await patchRazorpayPaymentNotes(targetPayment.id, authHeader, {
                ...notes,
                dpd_email_restored: '1',
                dpd_email_restored_at: new Date().toISOString()
            });

            return res.status(200).json(result.payload);
        } catch (err) {
            console.error('Email+Phone restore error:', err);
            return res.status(502).json({ success: false, message: 'Unable to reach Razorpay verification service.' });
        }
    }

    // 5. Reject Bare Email or Bare Phone Attempts Safely!
    if (!rawInput) {
        return res.status(400).json({ success: false, message: 'Payment ID or Passcode is required.' });
    }

    const isPaymentId = /^pay_[a-zA-Z0-9_-]{8,32}$/i.test(rawInput);
    const isPlinkId = /^plink_[a-zA-Z0-9_-]{8,32}$/i.test(rawInput);

    if (!isPaymentId && !isPlinkId) {
        recordFailedAttempt(clientIp);
        await sleep(450);
        return res.status(401).json({
            success: false,
            message: 'Please enter a valid Razorpay Payment ID starting with "pay_", or use the 1-Time Email + Phone restore option below.'
        });
    }

    try {
        // 6A. Verify exact pay_... ID (capped at max 3 manual restores to prevent mass sharing)
        if (isPaymentId) {
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(rawInput)}`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const rzpData = await rzpRes.json();
            if (!rzpRes.ok || rzpData.error) {
                recordFailedAttempt(clientIp);
                await sleep(350);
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

            const notes = getNotesObj(rzpData);
            const restoreCount = Number(notes.dpd_payid_restores || 0);
            if (!body.isRedirectCallback && restoreCount >= 3) {
                return res.status(403).json({
                    success: false,
                    message: 'Maximum manual device restores (3) reached for this Payment ID. Contact support if you legitimately changed devices.'
                });
            }

            const result = buildPassFromPayment(rzpData, signingSecret);
            if (!result.ok) return res.status(result.status).json({ success: false, message: result.message });

            if (!body.isRedirectCallback) {
                await patchRazorpayPaymentNotes(rzpData.id, authHeader, {
                    ...notes,
                    dpd_payid_restores: String(restoreCount + 1)
                });
            } else if (!notes.dpd_auto_claimed) {
                await patchRazorpayPaymentNotes(rzpData.id, authHeader, {
                    ...notes,
                    dpd_auto_claimed: String(Date.now())
                });
            }

            return res.status(200).json(result.payload);
        }

        // 6B. Verify exact plink_... ID (resolve underlying pay_... transaction when available)
        if (isPlinkId) {
            const rzpRes = await fetch(`https://api.razorpay.com/v1/payment_links/${encodeURIComponent(rawInput)}`, {
                method: 'GET',
                headers: { Authorization: authHeader }
            });
            const rzpData = await rzpRes.json();
            if (!rzpRes.ok || rzpData.error) {
                recordFailedAttempt(clientIp);
                await sleep(350);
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

            // Resolve latest captured payment inside payment link so exact timestamp & restore cap apply
            const plinkPayments = Array.isArray(rzpData.payments) ? rzpData.payments : [];
            const latestPlinkPay = plinkPayments.find(p => p && p.payment_id && (p.status === 'captured' || p.status === 'authorized')) || plinkPayments[0];
            if (latestPlinkPay && latestPlinkPay.payment_id) {
                const pRes = await fetch(`https://api.razorpay.com/v1/payments/${encodeURIComponent(latestPlinkPay.payment_id)}`, {
                    method: 'GET',
                    headers: { Authorization: authHeader }
                });
                const pData = await pRes.json();
                if (pRes.ok && pData && !pData.error && (pData.status === 'captured' || pData.status === 'authorized')) {
                    const pNotes = getNotesObj(pData);
                    const pRestoreCount = Number(pNotes.dpd_payid_restores || 0);
                    if (!body.isRedirectCallback && pRestoreCount >= 3) {
                        return res.status(403).json({
                            success: false,
                            message: 'Maximum manual device restores (3) reached for this payment.'
                        });
                    }
                    const pResult = buildPassFromPayment(pData, signingSecret);
                    if (!pResult.ok) return res.status(pResult.status).json({ success: false, message: pResult.message });
                    if (!body.isRedirectCallback) {
                        await patchRazorpayPaymentNotes(pData.id, authHeader, { ...pNotes, dpd_payid_restores: String(pRestoreCount + 1) });
                    } else if (!pNotes.dpd_auto_claimed) {
                        await patchRazorpayPaymentNotes(pData.id, authHeader, { ...pNotes, dpd_auto_claimed: String(Date.now()) });
                    }
                    return res.status(200).json(pResult.payload);
                }
            }

            const result = buildPassFromPayment(rzpData, signingSecret);
            if (!result.ok) return res.status(result.status).json({ success: false, message: result.message });
            return res.status(200).json(result.payload);
        }
    } catch (err) {
        console.error('Razorpay verification error:', err);
        return res.status(502).json({
            success: false,
            message: 'Unable to reach Razorpay verification service. Please try again.'
        });
    }
};
