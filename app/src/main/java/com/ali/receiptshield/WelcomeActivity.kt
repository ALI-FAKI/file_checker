package com.ali.receiptshield

import android.content.Intent
import android.os.Bundle
import android.view.View
import androidx.appcompat.app.AlertDialog
import androidx.appcompat.app.AppCompatActivity
import com.ali.receiptshield.data.StampRepository
import com.ali.receiptshield.databinding.ActivityWelcomeBinding
import java.util.Locale

/**
 * The app's first screen. A new user must choose their own Issuer ID before
 * anything else, so two people can never end up sharing a default name.
 * Once an ID is saved this screen opens the main screen straight away.
 */
class WelcomeActivity : AppCompatActivity() {

    private lateinit var repository: StampRepository

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        repository = StampRepository(this)

        // Already registered: go straight to the app.
        if (repository.hasIssuerId()) {
            openMain()
            return
        }

        val binding = ActivityWelcomeBinding.inflate(layoutInflater)
        setContentView(binding.root)

        binding.btnContinue.setOnClickListener {
            val id = binding.etNewIssuerId.text?.toString().orEmpty()
                .trim()
                .uppercase(Locale.ROOT)

            val problem = validate(id)
            if (problem != null) {
                binding.tvIdError.text = problem
                binding.tvIdError.visibility = View.VISIBLE
                return@setOnClickListener
            }

            binding.tvIdError.visibility = View.GONE
            confirmAndSave(id)
        }
    }

    private fun validate(id: String): String? {
        return when {
            id.length < 3 -> "Use at least 3 characters."
            id.length > 32 -> "Use 32 characters or fewer."
            !Regex("^[A-Z0-9_.-]+$").matches(id) ->
                "Use only letters, numbers, underscore (_), dash (-) or dot (.). No spaces."
            else -> null
        }
    }

    private fun confirmAndSave(id: String) {
        AlertDialog.Builder(this)
            .setTitle("Use $id?")
            .setMessage(
                "Your Issuer ID will be:\n\n$id\n\n" +
                    "People type this ID to add you as a co-signer, so make sure it is spelled the way you want."
            )
            .setPositiveButton("Yes, use $id") { _, _ ->
                repository.saveIssuerId(id)
                openMain()
            }
            .setNegativeButton("Change", null)
            .show()
    }

    private fun openMain() {
        startActivity(Intent(this, MainActivity::class.java))
        finish()
    }
}
