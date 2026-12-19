/** The supported PKI envelope types and the private types used by those envelopes. */
export const pkiSource = {
  name: 'PKI.asn1',
  text: `PKI DEFINITIONS EXPLICIT TAGS ::= BEGIN
  AlgorithmIdentifier ::= SEQUENCE {
    algorithm OBJECT IDENTIFIER, parameters ANY OPTIONAL
  }
  SubjectPublicKeyInfo ::= SEQUENCE {
    algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING
  }
  AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY }
  Name ::= SEQUENCE OF SET OF AttributeTypeAndValue
  Time ::= CHOICE { utc UTCTime, general GeneralizedTime }
  Validity ::= SEQUENCE { notBefore Time, notAfter Time }
  Extension ::= SEQUENCE {
    extnID OBJECT IDENTIFIER, critical BOOLEAN DEFAULT FALSE, extnValue OCTET STRING
  }
  TBSCertificate ::= SEQUENCE {
    version [0] EXPLICIT INTEGER DEFAULT 0,
    serialNumber INTEGER, signature AlgorithmIdentifier,
    issuer Name, validity Validity, subject Name, subjectPublicKeyInfo SubjectPublicKeyInfo,
    issuerUniqueID [1] IMPLICIT BIT STRING OPTIONAL,
    subjectUniqueID [2] IMPLICIT BIT STRING OPTIONAL,
    extensions [3] EXPLICIT SEQUENCE OF Extension OPTIONAL
  }
  Certificate ::= SEQUENCE {
    tbsCertificate TBSCertificate, signatureAlgorithm AlgorithmIdentifier, signatureValue BIT STRING
  }
  Attribute ::= SEQUENCE { type OBJECT IDENTIFIER, values SET OF ANY }
  CertificationRequestInfo ::= SEQUENCE {
    version INTEGER, subject Name, subjectPKInfo SubjectPublicKeyInfo,
    attributes [0] IMPLICIT SET OF Attribute
  }
  CertificationRequest ::= SEQUENCE {
    certificationRequestInfo CertificationRequestInfo,
    signatureAlgorithm AlgorithmIdentifier, signature BIT STRING
  }
  ContentInfo ::= SEQUENCE { contentType OBJECT IDENTIFIER, content [0] EXPLICIT ANY OPTIONAL }
END`,
};
export const pkiRoots = new Set(['PKI.Certificate','PKI.CertificationRequest',
  'PKI.AlgorithmIdentifier','PKI.SubjectPublicKeyInfo','PKI.ContentInfo']);

export const OID_REVISION = '1';
type Rule = {
  name: string;
  use: 'public' | 'signature' | 'both' | 'content' | 'digest' | 'curve';
  params: 'absent' | 'null' | 'curve' | 'pss' | 'either' | 'none';
  ref: string;
  keyBytes?: number;
  signatureBytes?: number;
};
export const OIDS: Readonly<Record<string,Rule>> = Object.freeze({
  '1.3.101.110': {name:'X25519',use:'public',params:'absent',keyBytes:32,ref:'RFC 8410'},
  '1.3.101.111': {name:'X448',use:'public',params:'absent',keyBytes:56,ref:'RFC 8410'},
  '1.3.101.112': {name:'Ed25519',use:'both',params:'absent',keyBytes:32,signatureBytes:64,ref:'RFC 8410'},
  '1.3.101.113': {name:'Ed448',use:'both',params:'absent',keyBytes:57,signatureBytes:114,ref:'RFC 8410'},
  '1.2.840.113549.1.1.1': {name:'rsaEncryption',use:'public',params:'null',ref:'RFC 3279'},
  '1.2.840.113549.1.1.5': {name:'sha1WithRSAEncryption',use:'signature',params:'null',ref:'RFC 3279'},
  '1.2.840.113549.1.1.10': {name:'RSASSA-PSS',use:'both',params:'pss',ref:'RFC 4055'},
  '1.2.840.113549.1.1.11': {name:'sha256WithRSAEncryption',use:'signature',params:'null',ref:'RFC 4055'},
  '1.2.840.113549.1.1.12': {name:'sha384WithRSAEncryption',use:'signature',params:'null',ref:'RFC 4055'},
  '1.2.840.113549.1.1.13': {name:'sha512WithRSAEncryption',use:'signature',params:'null',ref:'RFC 4055'},
  '1.2.840.10045.2.1': {name:'id-ecPublicKey',use:'public',params:'curve',ref:'RFC 5480'},
  '1.2.840.10045.4.3.2': {name:'ecdsa-with-SHA256',use:'signature',params:'absent',ref:'RFC 5758'},
  '1.2.840.10045.4.3.3': {name:'ecdsa-with-SHA384',use:'signature',params:'absent',ref:'RFC 5758'},
  '1.2.840.10045.4.3.4': {name:'ecdsa-with-SHA512',use:'signature',params:'absent',ref:'RFC 5758'},
  '1.2.840.10045.3.1.7': {name:'secp256r1',use:'curve',params:'none',keyBytes:32,ref:'RFC 5480'},
  '1.3.132.0.34': {name:'secp384r1',use:'curve',params:'none',keyBytes:48,ref:'RFC 5480'},
  '1.3.132.0.35': {name:'secp521r1',use:'curve',params:'none',keyBytes:66,ref:'RFC 5480'},
  '2.16.840.1.101.3.4.2.1': {name:'SHA-256',use:'digest',params:'either',ref:'RFC 5754'},
  '2.16.840.1.101.3.4.2.2': {name:'SHA-384',use:'digest',params:'either',ref:'RFC 5754'},
  '2.16.840.1.101.3.4.2.3': {name:'SHA-512',use:'digest',params:'either',ref:'RFC 5754'},
  '1.2.840.113549.1.7.1': {name:'data',use:'content',params:'none',ref:'RFC 5652'},
  '1.2.840.113549.1.7.2': {name:'signedData',use:'content',params:'none',ref:'RFC 5652'},
  '1.2.840.113549.1.7.3': {name:'envelopedData',use:'content',params:'none',ref:'RFC 5652'},
  '1.2.840.113549.1.7.5': {name:'digestedData',use:'content',params:'none',ref:'RFC 5652'},
  '1.2.840.113549.1.7.6': {name:'encryptedData',use:'content',params:'none',ref:'RFC 5652'},
} satisfies Record<string,Rule>);
