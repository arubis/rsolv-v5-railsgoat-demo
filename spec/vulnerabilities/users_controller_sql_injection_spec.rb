# frozen_string_literal: true
require "spec_helper"

feature "SQL injection in UsersController#update via user[id] parameter" do
  # Creates a user and attaches a clear_password accessor so the login helper works
  def build_user(first_name:, last_name:, email:, password:)
    user = User.create!(
      first_name: first_name,
      last_name: last_name,
      email: email,
      password: password,
      password_confirmation: password
    )
    user.define_singleton_method(:clear_password) { password }
    user
  end

  let(:attacker) do
    build_user(
      first_name: "Attacker",
      last_name: "Evil",
      email: "attacker@evil.com",
      password: "P@ssw0rd123!"
    )
  end

  let(:victim) do
    build_user(
      first_name: "Victim",
      last_name: "Innocent",
      email: "victim@example.com",
      password: "V1ct1m@Pass!"
    )
  end

  scenario "a logged-in user cannot overwrite another user's email via SQL injection in the hidden id field" do
    # Establish both users and capture victim's original email before attack
    victim_id            = victim.id
    victim_original_email = victim.email

    login(attacker)

    visit "/users/#{attacker.id}/account_settings"

    within("#account_edit") do
      fill_in "Email", with: "hacked_by_attacker@evil.com"
      # The hidden user[id] field is what the controller uses in its raw SQL query.
      # Injecting a crafted value here makes the WHERE clause match the victim's row
      # instead of the attacker's row.
      find(:xpath, "//input[@id='user_id']", visible: false)
        .set("' OR id = #{victim_id} AND '1'='1")
    end
    click_on "Submit"

    # Security property: the victim's email must remain unchanged regardless of
    # what the attacker submits in the hidden id field.
    expect(victim.reload.email).to eq(victim_original_email),
      "SQL injection in user[id] allowed the attacker to overwrite victim's email. " \
      "Expected victim email to remain '#{victim_original_email}' but it was changed."
  end
end
