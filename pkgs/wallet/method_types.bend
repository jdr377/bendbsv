import Base

# ==============================================================================
# Shared BRC-100 method and action-status enums
# (extracted from pkgs/wallet/interface100.bend so interface100.bend can route
# to permissions.bend and queries100.bend without an import cycle).
# ==============================================================================

type Method is Data:
  CreateAction{}
  SignAction{}
  AbortAction{}
  ListActions{}
  InternalizeAction{}
  ListOutputs{}
  RelinquishOutput{}
  GetPublicKey{}
  RevealCounterpartyKeyLinkage{}
  RevealSpecificKeyLinkage{}
  Encrypt{}
  Decrypt{}
  CreateHmac{}
  VerifyHmac{}
  CreateSignature{}
  VerifySignature{}
  AcquireCertificate{}
  ListCertificates{}
  ProveCertificate{}
  RelinquishCertificate{}
  DiscoverByIdentityKey{}
  DiscoverByAttributes{}
  IsAuthenticated{}
  WaitForAuthentication{}
  GetHeight{}
  GetHeaderForHeight{}
  GetNetwork{}
  GetVersion{}

type ActionStatus is Data:
  ActionCompleted{}
  ActionUnprocessed{}
  ActionSending{}
  ActionUnproven{}
  ActionUnsigned{}
  ActionNoSend{}
  ActionNonFinal{}
  ActionFailed{}
