import { ACCESS_EXPIRES_IN, REFRESH_EXPIRES_IN } from "../../../config/config.service.js";
import { logoutEnum } from "../../common/enums/security.enum.js";
import { baseRevokeTokenKey, deleteKey, keys, revokeTokenKey, set } from "../../common/services/index.js";
import { ConflictException, createLoginCredentials, decodeToken, decrypt } from "../../common/utils/index.js";
import { createOne, deleteMany, findOne, tokenModel, UserModel } from "../../DB/index.js";

const createRevokeToken = async ({ userId, jti, ttl }) => {
  await set({
    key: revokeTokenKey({ userId, jti }),
    value: jti,
    ttl
  })
  return;
}
export const logout = async ({ flag }, user, { jti, iat, sub }) => {
  let status = 200;
  switch (flag) {
    case logoutEnum.All:
      user.changeCredentialsTime = new Date()
      await user.save();
      await deleteKey(await keys(baseRevokeTokenKey(sub)))
      break;

    default:
      await createRevokeToken({
        userId: sub,
        jti,
        ttl: iat + REFRESH_EXPIRES_IN
      })
      status = 201
      break;
  }

  return status
}
export const profileImage = async (file, user) => {
  user.profilePic = file.finalPath;
  await user.save();
  return user;
}
export const profileCoverImages = async (files, user) => {
  user.coverProfilePic = files.map(file => file.finalPath)
  await user.save();
  return user;
}
export const profile = async (user) => {
  return user
}
export const shareProfile = async (userId) => {
  const profile = await findOne({
    model: UserModel,
    filter: {
      _id: userId
    },
    select: "firstName lastName username email phone picture "
  })
  if (profile.phone) {
    profile.phone = await decrypt(profile.phone);
  }
  return profile
}

export const rotate = async (user, { sub, jti, iat }, issuer) => {
  if ((iat + ACCESS_EXPIRES_IN) * 1000 >= Date.now() + (30000)) {
    throw ConflictException({ message: 'Current access token still valid' })
  }
  await createRevokeToken({
    userId: sub,
    jti,
    ttl: iat + REFRESH_EXPIRES_IN
  })
  return await createLoginCredentials(user, issuer)
}