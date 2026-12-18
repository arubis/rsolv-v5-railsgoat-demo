# frozen_string_literal: true
require "spec_helper"

RSpec.describe UsersController, type: :controller do
  describe "SQL injection via string-interpolated user id in #update" do
    let(:password) { "thi$ 1s cOmplExEr" }

    let!(:attacker) do
      User.create!(
        first_name: "Attacker",
        last_name:  "User",
        email:      "attacker@evil.com",
        password:   password,
        password_confirmation: password
      )
    end

    let!(:victim) do
      User.create!(
        first_name: "Victim",
        last_name:  "User",
        email:      "victim@legitimate.com",
        password:   password,
        password_confirmation: password
      )
    end

    before do
      # Authenticate as the attacker via session
      session[:user_id] = attacker.id
      # Analytics.create is called on every request; stub it to avoid unrelated failures
      allow(Analytics).to receive(:create)
    end

    it "does not allow an attacker to update another user's email via SQL injection in the user[id] parameter" do
      original_victim_email = victim.email

      # Craft a malicious id value that makes the WHERE clause match the victim.
      # The injected string closes the first quote, adds an OR clause targeting
      # the victim by id, and uses a tautology to close the final quote cleanly:
      #   WHERE id = '' OR id = <victim.id> AND '1'='1'
      malicious_id = "' OR id = #{victim.id} AND '1'='1"

      patch :update, params: {
        id:   attacker.id,
        user: {
          id:         malicious_id,
          email:      "hacked@evil.com",
          first_name: "Hacked",
          last_name:  "Account"
        }
      }

      # The victim's email must remain untouched.
      # On vulnerable code this FAILS because the injected query targets
      # the victim's row and updates it.
      expect(victim.reload.email).to eq(original_victim_email),
        "SQL injection in user[id] allowed attacker to overwrite victim's email " \
        "(got #{victim.reload.email.inspect}, expected #{original_victim_email.inspect})"
    end
  end
end
