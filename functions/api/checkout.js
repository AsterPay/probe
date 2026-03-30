const PLANS = {
  starter: { price_monthly: 'price_starter_monthly', price_yearly: 'price_starter_yearly', amount: 1900, name: 'Starter' },
  pro:     { price_monthly: 'price_pro_monthly',     price_yearly: 'price_pro_yearly',     amount: 4900, name: 'Pro' },
  team:    { price_monthly: 'price_team_monthly',    price_yearly: 'price_team_yearly',    amount: 14900, name: 'Team' },
};

export async function onRequestPost(context) {
  const STRIPE_KEY = context.env.STRIPE_SECRET_KEY;
  if (!STRIPE_KEY) {
    return new Response(JSON.stringify({ error: 'Stripe not configured' }), {
      status: 500, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }

  const { plan, billing, email, siteUrl } = await context.request.json();
  const p = PLANS[plan];
  if (!p) {
    return new Response(JSON.stringify({ error: 'Invalid plan' }), {
      status: 400, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }

  const isYearly = billing === 'yearly';
  const priceId = isYearly ? p.price_yearly : p.price_monthly;

  const params = new URLSearchParams();
  params.append('mode', 'subscription');
  params.append('success_url', `https://getprobe.xyz/success?plan=${plan}&session_id={CHECKOUT_SESSION_ID}`);
  params.append('cancel_url', 'https://getprobe.xyz/#pricing');
  params.append('line_items[0][price]', priceId);
  params.append('line_items[0][quantity]', '1');
  params.append('allow_promotion_codes', 'true');
  params.append('billing_address_collection', 'required');
  if (email) params.append('customer_email', email);
  if (siteUrl) params.append('metadata[site_url]', siteUrl);
  params.append('metadata[plan]', plan);

  try {
    const res = await fetch('https://api.stripe.com/v1/checkout/sessions', {
      method: 'POST',
      headers: {
        'Authorization': `Bearer ${STRIPE_KEY}`,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: params.toString(),
    });

    const session = await res.json();
    if (session.error) {
      return new Response(JSON.stringify({ error: session.error.message }), {
        status: 400, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
      });
    }

    return new Response(JSON.stringify({ url: session.url, id: session.id }), {
      headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  } catch (e) {
    return new Response(JSON.stringify({ error: e.message }), {
      status: 500, headers: { 'Content-Type': 'application/json', 'Access-Control-Allow-Origin': '*' }
    });
  }
}

export async function onRequestOptions() {
  return new Response(null, {
    headers: {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'POST, OPTIONS',
      'Access-Control-Allow-Headers': 'Content-Type',
    }
  });
}
