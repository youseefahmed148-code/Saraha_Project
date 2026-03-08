import { Router } from 'express'
import { confirmEmail, confirmLogin, enableTwoFactor, forgotPassword, login, loginWithGmail, reSendConfirmEmail, resetPassword, signup, signupWithGmail, updatePassword, verifyEnableTwoFactor } from './auth.service.js';
import { successResponse } from '../../common/utils/index.js';
import * as validators from './auth.validation.js'
import { validation } from '../../middleware/validation.middleware.js';
import { authentication } from '../../middleware/authentication.middleware.js';
const router = Router();

router.post("/signup", validation(validators.signup), async (req, res, next) => {
    const account = await signup(req.body)
    const message = "Registration successful. Please verify your email using OTP"
    return successResponse({ res, message: message, status: 201, data: { account } })
})
router.patch(
    "/confirm-email",
    validation(validators.confirmEmail),
    async (req, res, next) => {
        const account = await confirmEmail(req.body)
        return successResponse({ res })
    })
router.patch(
    "/reSend-confirm-email",
    validation(validators.reSendConfirmEmail),
    async (req, res, next) => {
        const account = await reSendConfirmEmail(req.body)
        return successResponse({ res })
    })
//Enable 2FA
router.post(
    "/enabl2fae-",
    authentication(),
    async (req, res) => {

        await enableTwoFactor(req.user._id)

        return successResponse({res,message: "OTP sent to enable 2FA"})

    })
//Verify OTP
router.post(
    "/verify-enable-2fa",
    async (req, res) => {

        await verifyEnableTwoFactor(req.body)

        return successResponse({res,message: "Two factor enabled"})

    })
//Confirm Login (OTP)
router.post(
    "/confirm-login",
    async (req, res) => {
        const credential = await confirmLogin(req.body, `${req.protocol}://${req.host}`)
        return successResponse({ res, data: { credential } })
    })
// updatePassword
router.patch(
    "/update-password",
    authentication(),
    validation(validators.update_Password),
    async (req, res, next) => {
        const result = await updatePassword({ userId: req.user._id, ...req.body });
        return successResponse({ res, message: "Password updated successfully" });
    })
// forgotPassword
router.post("/forgot-password", validation(validators.forget_Password), async (req, res,next) => {
    await forgotPassword(req.body);
    return successResponse({ res, message: "OTP sent to your email" });
});
// resetPassword
router.patch("/reset-password", validation(validators.reset_Password), async (req, res,next) => {
    await resetPassword(req.body);
    return successResponse({ res, message: "Password updated successfully" });
});
router.post("/login", validation(validators.login), async (req, res, next) => {

    const credential = await login(req.body, `${req.protocol}://${req.host}`)
    return successResponse({ res, data: { credential } })
})

router.post("/signup/gmail", async (req, res, next) => {
    const { account, status = 201 } = await signupWithGmail(req.body, `${req.protocol}://${req.host}`)
    return successResponse({ res, status, data: { account } })
})
router.post("/login/gmail", async (req, res, next) => {
    const account = await loginWithGmail(req.body, `${req.protocol}://${req.host}`)
    return successResponse({ res, data: { account } })
})

export default router