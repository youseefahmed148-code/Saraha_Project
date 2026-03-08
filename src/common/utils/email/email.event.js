import { EventEmitter } from 'node:events'
import { emailTemplate } from './template.email.js';
import { sendEmail } from './send.email.js';
export const emailEmitter = new EventEmitter()

emailEmitter.on("Confirm-Email", async ({to , subject="Verify_Account",code, title="Confirm-Email" }={}) => {
  try {
      await sendEmail({
        to,
        subject,
        html: emailTemplate({ code, title})
    })
  } catch (error) {
    console.log(`Fail to send user email ${error}`);
    
  }
})