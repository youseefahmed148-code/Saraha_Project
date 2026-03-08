import joi from 'joi'
import { generalValidationFields } from '../../common/utils/index.js'


export const login = {
    body:joi.object().keys({
    email: generalValidationFields.email.required(),
    password: generalValidationFields.password.required(),
}).required()
}

export const signup = {
    body: login.body.append().keys({
        username: generalValidationFields.username.required(),
        confirmPassword: generalValidationFields.confirmPassword('password').required(),
        phone: generalValidationFields.phone.required(),
    }).required(),
}

export const confirmEmail = {
    body: joi.object().keys({
        email: generalValidationFields.email.required(),
        otp:generalValidationFields.otp.required()
    }).required(),
}

export const reSendConfirmEmail = {
    body: joi.object().keys({
        email: generalValidationFields.email.required(),
    }).required(),
}

export const verify2FA = {
    body: joi.object().keys({
        email: generalValidationFields.email.required(),
        otp: generalValidationFields.otp.required()
    }).required()
};

export const forget_Password = {
    body: joi.object().keys({
        email: generalValidationFields.email.required()
    }).required()
};

export const reset_Password = {
    body: joi.object().keys({
        email: generalValidationFields.email.required(),
        otp: generalValidationFields.otp.required(),
        newPassword: generalValidationFields.password.required()
    }).required()
};
export const update_Password = {
    body: joi.object().keys({
        currentPassword: generalValidationFields.password.required(),
        newPassword: generalValidationFields.password.required()
    }).required()
};