export function canReadDocument({role,isPatientOwner=false,isOwner=false,hasGrant=false,isAssigned=false,hasActiveConsent=false,grantPurposeMatchesConsent=false}) {
  if (role === "patient") return isPatientOwner;
  if (role === "admin") return isOwner && hasActiveConsent;
  if (role !== "doctor" && role !== "nurse") return false;
  if (!isAssigned || !hasActiveConsent) return false;
  if (hasGrant) return grantPurposeMatchesConsent;
  return isOwner;
}
