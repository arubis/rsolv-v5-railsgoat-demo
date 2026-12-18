# frozen_string_literal: true
require "spec_helper"
require "base64"

RSpec.describe PasswordResetsController, type: :request do
  describe "POST /password_resets (reset_password action)" do
    let!(:victim) do
      User.create!(
        first_name: "Victim",
        last_name:  "User",
        email:      "victim_deser_#{SecureRandom.hex(6)}@example.com",
        password:   "OriginalP@ssw0rd!",
        password_confirmation: "OriginalP@ssw0rd!"
      )
    end

    it "does not allow an attacker to reset a user's password by submitting a Marshal-serialized user object" do
      # Record the original (hashed) password so we can detect any change
      original_password = victim.reload.password

      # Build the attacker's payload: Marshal-serialize the victim user object,
      # then Base64-encode it — exactly what the vulnerable code path accepts.
      malicious_param = Base64.encode64(Marshal.dump(victim))

      # POST to the unauthenticated reset endpoint with the crafted payload
      post "/password_resets",
        params: {
          user:             malicious_param,
          password:         "hacked_by_attacker!",
          confirm_password: "hacked_by_attacker!"
        }

      # SECURE behaviour: the endpoint must NOT deserialize arbitrary user-controlled
      # Marshal data and use it to modify database records.  The victim's stored
      # password should be identical to what it was before the request.
      expect(victim.reload.password).to eq(original_password),
        "Insecure deserialization: Marshal.load was called on user-supplied input, " \
        "allowing an unauthenticated attacker to overwrite the victim's password " \
        "without possessing any valid reset token."
    end
  end
end
