export const generateOtp = async () => {
    return Math.floor(Math.random() * 900000  + 100000)
}

export const compareOTP = (receivedOTP, storedOTP) => {
    return receivedOTP === storedOTP;
}