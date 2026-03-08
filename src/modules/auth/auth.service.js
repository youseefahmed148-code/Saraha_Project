import { model } from "mongoose";
import { CLIENT_IDS } from "../../../config/config.service.js";
import { OtpEmailTypeEnum, ProviderEnum } from "../../common/enums/index.js";
import { deleteKey, get, increment, otpBlockKey, otpMaxRequestKey, set, ttl} from "../../common/services/redis.service.js";
import { BadRequestException, ConflictException, NotFoundException, UnauthorizedException, compareHash, createLoginCredentials, emailEmitter, emailTemplate, encrypt, generateHash, generateOtp, sendEmail } from "../../common/utils/index.js";
import { UserModel, findOne, createOne, updateOne, deleteOne } from "../../DB/index.js";
import { OAuth2Client } from 'google-auth-library';

const generateAndSendConfirmEmailOtp = async (email, type = OtpEmailTypeEnum.CONFIRM_EMAIL) => {
    // check block condition
    const blockKey = otpBlockKey(email)
    const remainingBlockTime = await ttl(blockKey);
    if (remainingBlockTime > 0) {
        throw ConflictException({ message: `you have reached max request trail count please try again later after ${remainingBlockTime} seconds` })
    }
    //check max request trail 
    const maxTrailCountKey = otpMaxRequestKey(email);
    const checkMaxOtpRequest = Number(await get(maxTrailCountKey) || 0)
    if (checkMaxOtpRequest >= 3) {
        await set({
            key: blockKey,
            value: 0,
            ttl: 300
        })
        throw ConflictException({ message: `you have reached max request trail count please try again later after 300 seconds` })
    }
    const code = await generateOtp();
    const key = `${type.keyPrefix}:${email}`;
    await set({
        key,
        value: await generateHash({ plainText: `${code}` }),
        ttl: 120
    })

    checkMaxOtpRequest > 0 ? await increment(maxTrailCountKey) : await set({ key: maxTrailCountKey, value: 1, ttl: 300 })


    emailEmitter.emit(
        "Confirm-Email",
        {
            to: email,
            subject: type.subject,
            code,
            title: type.title
        })
    return;
}

export const signup = async (inputs) => {
    const { username, email, password, phone } = inputs;

    const checkUserExist = await findOne({
        model: UserModel,
        filter: { email },
        select: 'email',
        option: {}
    });
    if (checkUserExist) {
        throw ConflictException({ message: 'Email Exist' })
    }
    const user = await createOne({
        model: UserModel,
        data: [{
            username,
            email,
            password: await generateHash({ plainText: password }),
            phone: await encrypt(phone),
            provider: ProviderEnum.System
        }]
    })
    await generateAndSendConfirmEmailOtp(email, OtpEmailTypeEnum.CONFIRM_EMAIL);
    return user
}

export const confirmEmail = async (inputs) => {
    const { email, otp } = inputs;

    const account = await findOne({
        model: UserModel,
        filter: { email, confirmEmail: { $exists: false }, provider: ProviderEnum.System }
    });
    if (!account) {
        throw NotFoundException({ message: 'Fail to matching account' })
    }
    const key = `${OtpEmailTypeEnum.CONFIRM_EMAIL.keyPrefix}:${email}`;
    const hashOtp = await get(key)
    if (!hashOtp) {
        throw NotFoundException({ message: 'Expired Otp' })
    }
    if (!await compareHash({ plainText: otp, cipherText: hashOtp })) {
        throw ConflictException({ message: 'Invalid otp' })
    }
    account.confirmEmail = new Date()
    await account.save()
    await deleteKey(key)
    return;
}

export const reSendConfirmEmail = async (inputs) => {
    const { email } = inputs;
    const account = await findOne({
        model: UserModel,
        filter: { email, confirmEmail: { $exists: false }, provider: ProviderEnum.System }
    });
    if (!account) {
        throw NotFoundException({ message: 'Fail to matching account' })
    }
    const key = `${OtpEmailTypeEnum.CONFIRM_EMAIL.keyPrefix}:${email}`

    const remainingTime = await ttl(key)
    if (remainingTime > 0) {
        throw ConflictException({ message: `Sorry we cannot provide new otp until exits one is expired you can try again later after ${remainingTime}` })
    }
    await generateAndSendConfirmEmailOtp(email, OtpEmailTypeEnum.CONFIRM_EMAIL);

    return;
}

//Enable 2FA
export const enableTwoFactor = async (userId) => {

    const user = await findOne({
        model: UserModel,
        filter: { _id: userId }
    });

    if (!user) {
        throw NotFoundException({ message: "User not found" });
    }

    if (user.isTwoFactorEnabled) {
        throw ConflictException({ message: "2FA already enabled" });
    }
    await generateAndSendConfirmEmailOtp(user.email, OtpEmailTypeEnum.ENABLE_2FA)

    return;
};

//Verify OTP
export const verifyEnableTwoFactor = async ({ email, otp }) => {

    const user = await findOne({
        model: UserModel,
        filter: { email }
    });

    if (!user) {
        throw NotFoundException({ message: "User not found" });
    }

    const storedOtp = await get(`enable-2fa:${email}`);

    if (!storedOtp) {
        throw BadRequestException({ message: "Expired OTP" });
    }

    const match = await compareHash({
        plainText: otp,
        cipherText: storedOtp
    });

    if (!match) {
        throw ConflictException({ message: "Invalid OTP" });
    }

    user.isTwoFactorEnabled = true;

    await user.save();

    await deleteKey(`enable-2fa:${email}`);

    return;
};
//Confirm Login (OTP)
export const confirmLogin = async ({ email, otp }, issuer) => {
    const user = await findOne({
        model: UserModel,
        filter: { email }
    });

    if (!user) {
        throw NotFoundException({ message: "User not found" })
    }

    const storedOtp = await get(`login-2fa:${email}`);

    if (!storedOtp) {
        throw BadRequestException({ message: "Expired OTP" })
    }

    const match = await compareHash({
        plainText: otp,
        cipherText: storedOtp
    });

    if (!match) {
        throw ConflictException({ message: "Invalid OTP" })
    }

    await deleteKey(`login-2fa:${email}`);

    return await createLoginCredentials(user, issuer);
}
//updatePassword
export const updatePassword = async ({ userId, currentPassword, newPassword }) => {

    const user = await UserModel.findById(userId);
    if (!user) {
        throw NotFoundException({ message: "User not found" });
    }
    const isMatch = await compareHash({
        plainText: currentPassword,
        cipherText: user.password
    });

    if (!isMatch) {
        throw BadRequestException({ message: "Current password is incorrect" });
    }

    const newHashedPassword = await generateHash({ plainText: newPassword });
    await updateOne({
        model: UserModel,
        filter: { _id: userId },
        update: { $set: { password: newHashedPassword } }
    });
    return;
};
//forgotPassword
export const forgotPassword = async ({ email }) => {
    const user = await findOne({ model: UserModel, filter: { email } });
    if (!user) {
        throw NotFoundException({ message: "User not found" });
    }
    await generateAndSendConfirmEmailOtp(email, OtpEmailTypeEnum.FORGOT_PASSWORD)
    return;
};
//resetPassword
export const resetPassword = async ({ email, otp, newPassword }) => {

    const user = await findOne({ model: UserModel, filter: { email } });
    if (!user) {
        throw NotFoundException({ message: "User not found" });
    }

    const storedOtp = await get(`forgot-password:${email}`);
    if (!storedOtp) {
        throw BadRequestException({ message: "Expired OTP" });
    }

    const match = await compareHash({ plainText: String(otp).trim(), cipherText: storedOtp });
    if (!match) {
        throw ConflictException({ message: "Invalid OTP" });
    }

    const newHashedPassword = await generateHash({ plainText: newPassword });

    await updateOne({
        model: UserModel,
        filter: { _id: user._id },
        update: { $set: { password: newHashedPassword } }
    });

    await deleteKey(`forgot-password:${email}`);

    return;
};

export const login = async (inputs, issuer) => {
    const { email, password } = inputs;
    const user = await findOne(
        {
            model: UserModel,
            filter: { email, provider: ProviderEnum.System, confirmEmail: { $exists: true } },
            select: '',
            // option: {
            //     lean: true,
            // }
        }
    );
    if (!user) {
        throw NotFoundException({ message: 'invalid login credentials or invalid login approach' })
    }
    // check if account locked
    if (user.lockUntil && user.lockUntil > Date.now()) {
        const remaining = Math.ceil((user.lockUntil - Date.now()) / 1000);
        throw ConflictException({
            message: `Account locked. Try again after ${remaining} seconds`
        })
    }


    let match = await compareHash({ plainText: password, cipherText: user.password })
    if (!match) {
        user.loginAttempts += 1;

        // lock account after 5 attempts
        if (user.loginAttempts >= 5) {
            user.lockUntil = new Date(Date.now() + 5 * 60 * 1000);
            user.loginAttempts = 0;
        }

        await user.save();

        throw NotFoundException({ message: 'invalid login credentials' })
    }
    // success login -> reset attempts
    user.loginAttempts = 0;
    user.lockUntil = undefined;
    await user.save();
    // if 2FA enabled
    if (user.isTwoFactorEnabled) {

        await generateAndSendConfirmEmailOtp(email, OtpEmailTypeEnum.LOGIN_2FA)

        return {
            twoFactorRequired: true,
            email
        }
    }
    return await createLoginCredentials(user, issuer)
}

const verifyGoogleAccount = async (idToken) => {
    const client = new OAuth2Client();
    const ticket = await client.verifyIdToken({
        idToken,
        audience: CLIENT_IDS,
    });
    const payload = ticket.getPayload();
    if (!payload?.email_verified) {
        throw BadRequestException({ message: 'Fail to verify this account with google' })
    }
    return payload;
}

export const loginWithGmail = async ({ idToken }, issuer) => {

    const payload = await verifyGoogleAccount(idToken);
    const user = await findOne({ model: UserModel, filter: { email: payload.email, provider: ProviderEnum.Google } });
    if (!user) {
        throw NotFoundException({ message: 'invalid login credentials or invalid login approach' })

    }

    return await createLoginCredentials(user, issuer)
}

export const signupWithGmail = async ({ idToken }, issuer) => {

    const payload = await verifyGoogleAccount(idToken);
    const checkUserExist = await findOne({ model: UserModel, filter: { email: payload.email } });
    if (checkUserExist) {
        if (checkUserExist?.provider == ProviderEnum.System) {
            throw ConflictException({ message: 'account already exist with different provider' })
        }
        const account = await loginWithGmail({ idToken }, issuer)
        return { account, status: 200 }
    }
    const user = await createOne(
        {
            model: UserModel,
            data: [{
                firstName: payload.given_name,
                lastName: payload.family_name,
                email: payload.email,
                provider: ProviderEnum.Google,
                profilePic: payload.picture,
                confirmEmail: new Date()
            }]
        })
    return { account: await createLoginCredentials(user, issuer) }
}