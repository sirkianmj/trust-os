import { api } from 'sdk';
import { validatePurchaseIntent } from '../lib/purchases.js';

const ERROR_MESSAGES = {
  INVALID_INVOICE_PAYLOAD: 'This invoice is invalid. Please create a new purchase.',
  INVALID_PAYER: 'The purchaser could not be verified.',
  INVALID_CURRENCY: 'Only Telegram Stars payments are accepted.',
  INVALID_AMOUNT: 'The payment amount is invalid.',
  PURCHASE_NOT_FOUND: 'This purchase does not exist. Please create a new invoice.',
  PURCHASE_NOT_PENDING: 'This purchase has already been processed or is unavailable.',
  PURCHASER_MISMATCH: 'This invoice belongs to another Telegram account.',
  PURCHASE_CURRENCY_MISMATCH: 'The invoice currency does not match the purchase.',
  PURCHASE_AMOUNT_MISMATCH: 'The invoice amount does not match the purchase.',
  PURCHASE_EXPIRED: 'This invoice has expired. Please create a new purchase.',
};

export default async function (pcq) {
  const checkoutId = pcq?.id;

  // Telegram requires a query ID to answer the pre-checkout request.
  if (typeof checkoutId !== 'string' || !checkoutId) {
    throw new Error('PRE_CHECKOUT_QUERY_ID_MISSING');
  }

  const reject = async (message) => {
    await api.answerPreCheckoutQuery({
      pre_checkout_query_id: checkoutId,
      ok: false,
      error_message: message,
    });
  };

  try {
    const result = await validatePurchaseIntent({
      invoicePayload: pcq.invoice_payload,
      payerTelegramId: pcq.from?.id,
      currency: pcq.currency,
      totalAmount: pcq.total_amount,
    });

    if (!result.ok) {
      await reject(
        ERROR_MESSAGES[result.reason] ||
        'This purchase could not be verified. Please create a new invoice.'
      );
      return;
    }

    await api.answerPreCheckoutQuery({
      pre_checkout_query_id: checkoutId,
      ok: true,
    });
  } catch {
    // Never approve a checkout when purchase validation fails.
    await reject(
      'Purchase verification is temporarily unavailable. Please try again.'
    );
  }
}
