export const GenderEnum = {
    Male:0,
    Female:1,
}

export const RoleEnum ={
    Admin:0,
    User:1,
}
export const ProviderEnum = {
    System:0,
    Google:1,
}
export const OtpEmailTypeEnum = Object.freeze({
    CONFIRM_EMAIL: { keyPrefix: "confirm-email", subject: "Confirm-Email", title: "Confirm Your Email" },
    ENABLE_2FA: { keyPrefix: "enable-2fa", subject: "Enable Two Factor", title: "Enable Two Factor Authentication" },
    LOGIN_2FA: { keyPrefix: "login-2fa", subject: "Login Verification", title: "Login OTP" },
    FORGOT_PASSWORD: { keyPrefix: "forgot-password", subject: "Reset Password", title: "Reset Your Password" }
});