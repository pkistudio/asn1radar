// A structurally valid, degenerate CMS SignedData with empty digest and
// signer sets. This is a type-detection fixture, not an electronic signature.
export const content = Buffer.from('302306092a864886f70d010702a01630140201013100300b06092a864886f70d0107013100','hex');
export const pdfPrefix = Buffer.from('%PDF-1.7\n<< /Type /Sig /SubFilter /adbe.pkcs7.detached /Contents <');
export const pdfLike = Buffer.concat([
  pdfPrefix, Buffer.from(content.toString('hex').toUpperCase()+'00'.repeat(128)+'> >>\n%%EOF'),
]);
