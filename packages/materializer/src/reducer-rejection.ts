/** The same immediate rejection primitive in production execution and bounded property checks. */
export const REDUCER_REJECTION_PRELUDE = `
const __reject = (code, detail) => {
  const err = new Error(detail !== undefined ? String(detail) : String(code || 'rejected'));
  err.__chronologReject = true;
  err.code = typeof code === 'string' && code.length > 0 ? code : 'rejected';
  if (detail !== undefined && detail !== null) err.detail = String(detail);
  throw err;
};
`.trim()
